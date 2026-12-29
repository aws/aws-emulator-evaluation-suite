"""insights-pct-fractional-percent-takes-the-next-rank."""
from __future__ import annotations

import json
import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-pct-fractional-percent-takes-the-next-rank"
GROUP = "insights"
SERVICES = ["logs"]

_LATENCIES = [45, 15, 70, 5, 60, 30, 80, 25, 10, 55, 40, 75, 20, 65, 35, 50]
# Over sixteen values the ranks change at 6.25 and 18.75. 6.2 and 6.3 sit either side of 6.25, and
# 18.7 just below 18.75: rounding up, to nearest or down to an integer moves one of them off its rank.
_PERCENTS = {"p6": "6", "p6_2": "6.2", "p6_3": "6.3", "p7": "7", "p18_7": "18.7", "p19": "19"}
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _cleanup(fn, *not_found):
    """Call ``fn`` at teardown, raising everything but the resource's not-found codes."""

    def act():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return act


def _final_rows(logs, qid, budget_s=90.0):
    """``qid``'s rows (no @ptr) after it finishes; a status other than Complete fails."""
    give_up = time.monotonic() + budget_s
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] not in ("Scheduled", "Running"):
            assert got["status"] == "Complete", f"pct query ended {got['status']!r}, not Complete"
            return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in got["results"]]
        if time.monotonic() > give_up:
            raise AssertionError(f"pct query still {got['status']!r} after {budget_s}s")
        time.sleep(1.0)


def _nearest_rank(values, percent):
    """The value at rank ceil(percent/100 * n) of the sorted values, at least rank 1."""
    ordered = sorted(values)
    rank = max(1, math.ceil(float(percent) / 100.0 * len(ordered)))
    return ordered[rank - 1]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """stats pct(field, p) takes a fractional p as given: over sixteen seeded values pct 6.2 keeps
    pct 6's value, pct 6.3 takes the next ranked one, and pct 18.7 stays one rank below pct 19.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Stats.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lg-pctfrac-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda g=group: logs.delete_log_group(logGroupName=g), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="api")

    epoch_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="api",
        logEvents=[
            {"timestamp": epoch_ms + i, "message": json.dumps({"route": "/v1/items", "ms": v})}
            for i, v in enumerate(_LATENCIES)
        ],
    )
    window = {"logGroupName": group, "startTime": epoch_ms // 1000 - 600, "endTime": epoch_ms // 1000 + 600}

    projections = ", ".join(f"pct(ms, {p}) as {alias}" for alias, p in _PERCENTS.items())
    query = f"stats {projections}, count(*) as seen"
    rows = []
    for attempt in range(10):
        qid = logs.start_query(queryString=query, **window)["queryId"]
        assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), f"StartQuery returned queryId {qid!r}, not a UUID"
        rows = _final_rows(logs, qid)
        if rows and rows[0].get("seen") == str(len(_LATENCIES)):
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))  # poll-interval: backs off while events land

    want = {alias: str(_nearest_rank(_LATENCIES, p)) for alias, p in _PERCENTS.items()}
    want["seen"] = str(len(_LATENCIES))
    assert rows == [want], f"{query!r} gave {rows!r}, expected [{want!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
