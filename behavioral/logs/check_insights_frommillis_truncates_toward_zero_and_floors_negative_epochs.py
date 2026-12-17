"""insights-frommillis-truncates-toward-zero-and-floors-negative-epochs."""
from __future__ import annotations

import json
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-frommillis-truncates-toward-zero-and-floors-negative-epochs"
GROUP = "insights"
SERVICES = ["logs"]

_HOUR_MS = 3_600_000
_DAY_MS = 86_400_000

# Epoch-millisecond operands: the epoch itself, pre-1970 values, fractions of a millisecond, a day's
# last millisecond, and the first millisecond of year 10000.
_EPOCHS = {
    "m01": 0,
    "m02": -1,
    "m03": -1000,
    "m04": -1.5,
    "m05": 1.5,
    "m06": 86_399_999,
    "m07": -86_400_001,
    "m08": 1_700_000_000_123.7,
    "m09": 253_402_300_800_000,
}
_QUERY = (
    "fields k, fromMillis(t) as ts, toMillis(fromMillis(t)) as back,"
    " toMillis(datefloor(fromMillis(t), 1d)) as day_floor,"
    " toMillis(dateceil(fromMillis(t), 1h)) as hour_ceil | sort k asc"
)


def _wait_s(ctx, ceiling: float = 240.0) -> float:
    """Seconds a single wait may take, leaving room for cleanup."""
    left = ctx.time_left()
    return ceiling if left is None else max(20.0, min(ceiling, left - 45.0))


def _cleanup_group(logs, group: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _complete(logs, group: str, window, text: str) -> list:
    """Rows of one finished Insights query, each a dict without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    limit = time.monotonic() + 60
    while True:
        out = logs.get_query_results(queryId=qid)
        if out["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < limit, f"{text!r} still {out['status']!r} after 60s"
        time.sleep(1)
    assert out["status"] == "Complete", f"{text!r} ended {out['status']!r}, expected 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in out["results"]]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """fromMillis() truncates a fractional epoch toward zero and accepts pre-1970 and year-10000 values;
    datefloor() then floors negatives down a day, dateceil() moves to the next hour, and text yields none.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqepoch-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="epochs")

    planted = [{"k": k, "t": t} for k, t in _EPOCHS.items()] + [{"k": "m10", "t": "1700000000000"}]
    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(logGroupName=group, logStreamName="epochs", logEvents=[
        {"timestamp": t0 + i, "message": json.dumps(e)} for i, e in enumerate(planted)
    ])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 1800, now + 300)

    # Events become searchable asynchronously; wait for all of them before grading.
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        seen = _complete(logs, group, window, "fields k")
        if len(seen) == len(planted):
            break
        assert time.monotonic() < deadline, f"{len(seen)} of {len(planted)} events searchable before the deadline"
        time.sleep(2)

    rows = {r.get("k"): r for r in _complete(logs, group, window, _QUERY)}
    assert sorted(rows) == sorted(e["k"] for e in planted), f"expected one row per event, got {sorted(rows)!r}"
    for k, t in _EPOCHS.items():
        row = rows[k]
        whole = math.trunc(t)
        floor_day = (whole // _DAY_MS) * _DAY_MS
        next_hour = (whole // _HOUR_MS) * _HOUR_MS + _HOUR_MS
        assert "ts" in row, f"{k}: fromMillis({t!r}) produced no value: {row!r}"
        assert float(row.get("back", "nan")) == float(whole), (
            f"{k}: toMillis(fromMillis({t!r})) = {row.get('back')!r}, expected {whole}"
        )
        assert float(row.get("day_floor", "nan")) == float(floor_day), (
            f"{k}: datefloor(fromMillis({t!r}), 1d) = {row.get('day_floor')!r}, expected {floor_day}"
        )
        assert float(row.get("hour_ceil", "nan")) == float(next_hour), (
            f"{k}: dateceil(fromMillis({t!r}), 1h) = {row.get('hour_ceil')!r}, expected {next_hour}"
        )
    assert rows["m10"] == {"k": "m10"}, f"fromMillis of a text field must yield nothing, got {rows['m10']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
