"""insights-tomillis-yields-nothing-for-non-timestamp-fields."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-tomillis-yields-nothing-for-non-timestamp-fields"
GROUP = "insights-grammar"
SERVICES = ["logs"]

_QUERY = (
    "fields seq, toMillis(word) as of_word, toMillis(digits) as of_digits, "
    "toMillis(absent_field) as of_absent, tomillis(@timestamp) as lower, "
    "toMillis(bin(1m)) as binned | sort seq asc"
)


def _bound(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, inside the runner's remaining time, never under 20."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _remove_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _complete(logs, ctx, group: str, window: tuple, text: str) -> list[dict]:
    """Run ``text`` to Complete and return its rows as field->value maps, @ptr dropped."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + _bound(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was {page['status']!r} past its wait")
        time.sleep(1.0)
    assert page["status"] == "Complete", f"{text!r} ended {page['status']!r}"
    return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in page["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """toMillis gives no value for a text field, a digit-string field or an absent field, while
    tomillis(@timestamp) in any case and toMillis(bin(1m)) give the event's and its minute's epoch ms.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-tomillis-types-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _remove_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="mixed")
    origin = int(time.time() * 1000) - 75_000
    stamps = [origin + 2_311 * i + 7 for i in range(3)]
    bodies = [{"seq": i, "word": f"item{i}", "digits": str(40 + i)} for i in range(3)]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="mixed",
        logEvents=[{"timestamp": ts, "message": json.dumps(b)} for ts, b in zip(stamps, bodies)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events refused: {put['rejectedLogEventsInfo']!r}"
    window = (origin // 1000 - 600, int(time.time()) + 300)

    # Insights indexes new events asynchronously: count until every event is visible.
    for attempt in range(12):
        tally = _complete(logs, ctx, group, window, "stats count(*) as n")
        if tally and tally[0].get("n") == str(len(stamps)):
            break
        assert attempt < 11, f"not every event became queryable; last count {tally!r}"
        time.sleep(2.0)

    rows = _complete(logs, ctx, group, window, _QUERY)
    keys = [sorted(r) for r in rows]
    assert keys == [["binned", "lower", "seq"]] * len(stamps), (
        f"expected only seq, lower and binned per row (no toMillis of a non-timestamp), got {rows!r}"
    )
    got = [(r["seq"], float(r["lower"]), float(r["binned"])) for r in rows]
    want = [(str(i), float(ts), float(ts - ts % 60_000)) for i, ts in enumerate(stamps)]
    assert got == want, f"(seq, tomillis(@timestamp), toMillis(bin(1m))): expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
