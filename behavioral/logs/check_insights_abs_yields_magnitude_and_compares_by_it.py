"""insights-abs-yields-magnitude-and-compares-by-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-abs-yields-magnitude-and-compares-by-it"
GROUP = "insights"
SERVICES = ["logs"]

# label -> numeric value written in that event's JSON body; the last three sit at the edges of a
# double: a small fraction, an integer one past 2**53, and the largest finite magnitude.
_SAMPLES = {
    "neg-frac": -7.25, "neg-int": -12, "pos-int": 3, "zero": 0, "pos-frac": 4.5,
    "tiny": -0.000125, "past-2-53": -(2**53 + 1), "largest": -1.7976931348623157e308,
}
# label -> JSON body whose n is no number, so abs() has nothing to yield
_NON_NUMERIC = {"text": {"label": "text", "n": "abc"}, "absent": {"label": "absent"}}
_DONE = ("Complete", "Failed", "Cancelled", "Timeout", "Unknown")
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _budget(ctx, cap_s: float) -> float:
    """Seconds a wait may use: at most ``cap_s``, inside what the runner leaves, never below 20."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - 45.0))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _finished(logs, ctx, group: str, text: str) -> dict:
    """Start ``text`` over the group and read results until the query leaves Running."""
    start = int(time.time()) - 1800
    qid = logs.start_query(
        logGroupName=group, startTime=start, endTime=int(time.time()) + 600, queryString=text
    )["queryId"]
    assert _QUERY_ID.fullmatch(qid or ""), f"StartQuery returned a query id of {len(qid or '')} chars, not a UUID"
    stop_at = time.monotonic() + _budget(ctx, 120.0)
    while True:
        page = logs.get_query_results(queryId=qid)
        if page["status"] in _DONE:
            return page
        if time.monotonic() > stop_at:
            raise AssertionError(f"query {text!r} still {page['status']!r} when its wait ran out")
        time.sleep(1.5)


def _table(page: dict) -> list[dict]:
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in page["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """abs() yields each number's magnitude whatever its sign, out to a double's edges, and none for a
    non-numeric or missing field; a comparison over abs() is 1 for a large magnitude of either sign.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lq-abs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    stream = "numbers"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    t0 = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": t0 + i, "message": json.dumps(body)}
            for i, body in enumerate(
                [{"label": label, "n": value} for label, value in _SAMPLES.items()]
                + list(_NON_NUMERIC.values())
            )
        ],
    )
    total = len(_SAMPLES) + len(_NON_NUMERIC)

    # Ingested events become queryable after a short delay; wait until every one is counted.
    stop_at = time.monotonic() + _budget(ctx, 180.0)
    for attempt in range(1, 21):
        counted = _finished(logs, ctx, group, "stats count(*) as total")
        assert counted["status"] == "Complete", f"count query ended {counted['status']!r}"
        rows = _table(counted)
        if rows and rows[0].get("total") == str(total):
            break
        if attempt == 20 or time.monotonic() > stop_at:
            raise AssertionError(f"expected {total} queryable events, last count rows {rows!r}")
        time.sleep(2)

    projected = _finished(logs, ctx, group, "fields label, n, abs(n) as magnitude")
    assert projected["status"] == "Complete", f"abs() projection ended {projected['status']!r}"
    by_label = {r.get("label"): r for r in _table(projected)}
    labels = set(_SAMPLES) | set(_NON_NUMERIC)
    assert set(by_label) == labels, f"projection labels {sorted(by_label)!r}, wanted {sorted(labels)!r}"
    for label, value in _SAMPLES.items():
        # Numbers are read as doubles, so the expected magnitude is the double nearest the text.
        want = float(abs(value))
        got = by_label[label].get("magnitude")
        assert got is not None and float(got) == want, (
            f"abs({value}) for {label!r} returned {got!r}; expected {want!r}"
        )
    for label in _NON_NUMERIC:
        assert "magnitude" not in by_label[label], (
            f"abs() over a non-numeric n for {label!r} yielded {by_label[label]!r}; expected no magnitude"
        )

    # A comparison over the magnitude is true for both signs: -7.25 and -12 pass, 4.5 does not.
    threshold = 5
    compared = _finished(logs, ctx, group, f"fields label, abs(n) > {threshold} as big")
    assert compared["status"] == "Complete", f"abs() comparison ended {compared['status']!r}"
    got = {r.get("label"): r.get("big") for r in _table(compared) if r.get("label") in _SAMPLES}
    want = {label: "1" if abs(value) > threshold else "0" for label, value in _SAMPLES.items()}
    assert got == want, f"abs(n) > {threshold} yielded {got!r}; expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
