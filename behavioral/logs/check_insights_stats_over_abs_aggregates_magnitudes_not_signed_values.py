"""insights-stats-over-abs-aggregates-magnitudes-not-signed-values."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-stats-over-abs-aggregates-magnitudes-not-signed-values"
GROUP = "insights"
SERVICES = ["logs"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Signed readings: the largest magnitude is negative, so max(d) and max(abs(d)) disagree.
_READINGS = {"north": -7.5, "east": 3.0, "south": -1.0, "west": -12.0, "up": 4.25}
_AGGREGATE = (
    "stats sum(abs(d)) as total_mag, sum(d) as total_net, "
    "max(abs(d)) as top_mag, max(d) as top_net, count(*) as seen"
)


def _drop_group(logs, name):
    """Delete the log group; only its own not-found answer means it is already gone."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_s(ctx, ceiling):
    """A wait bounded by ``ceiling`` and by what the runner still leaves this check."""
    left = ctx.time_left()
    return ceiling if left is None else max(15.0, min(ceiling, left - 30.0))


def _answer(logs, ctx, group, start, end, text):
    """Rows (field -> value, no @ptr) of ``text`` once its query has finished."""
    qid = logs.start_query(logGroupName=group, startTime=start, endTime=end, queryString=text)["queryId"]
    assert _UUID.fullmatch(qid or ""), f"StartQuery gave a query id of length {len(qid or '')}, not a UUID"
    stop = time.monotonic() + _wait_s(ctx, 90.0)
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"{text!r} was still {out['status']!r} when the wait ended")
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} finished {out['status']!r}, not 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """abs() as a stats operand: sum() and max() over abs(d) aggregate each event's magnitude, while
    the same aggregates over d keep the sign, so a negative reading dominates only the magnitude max.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ins-absagg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="readings")

    base = int(time.time() * 1000) - 20_000
    put = logs.put_log_events(
        logGroupName=group, logStreamName="readings",
        logEvents=[{"timestamp": base + i, "message": json.dumps({"dir": k, "d": v})}
                   for i, (k, v) in enumerate(_READINGS.items())],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    start, end = base // 1000 - 600, int(time.time()) + 600

    # A freshly written event reaches queries after a short ingestion delay.
    stop = time.monotonic() + _wait_s(ctx, 180.0)
    for attempt in range(20):
        rows = _answer(logs, ctx, group, start, end, _AGGREGATE)
        if rows and rows[0].get("seen") == str(len(_READINGS)):
            break
        if attempt == 19 or time.monotonic() > stop:
            raise AssertionError(f"expected {len(_READINGS)} events counted, last rows {rows!r}")
        time.sleep(2)

    assert len(rows) == 1, f"an ungrouped stats query returned {len(rows)} rows: {rows!r}"
    got = {name: float(rows[0][name]) for name in ("total_mag", "total_net", "top_mag", "top_net")}
    values = list(_READINGS.values())
    want = {
        "total_mag": sum(abs(v) for v in values),
        "total_net": sum(values),
        "top_mag": max(abs(v) for v in values),
        "top_net": max(values),
    }
    assert got == want, f"aggregates over abs(d) and d: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
