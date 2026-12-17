"""insights-greatest-compares-signed-fractional-and-wide-integer-operands."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-greatest-compares-signed-fractional-and-wide-integer-operands"
GROUP = "insights"
SERVICES = ["logs"]

# Operands a, b, c per row. Values past 2**53 compare as IEEE-754 doubles, so 2**53 + 1 reads as 2**53
# and 2**53 + 3 and 2**53 + 5 both read as 2**53 + 4; text, booleans, null and maps are passed over.
_ROWS = {
    "r1-negative": (-3.25, -10, -0.5),
    "r2-fraction": (1.5, 1.25, 1.375),
    "r3-tiny": (1e-7, 0, -0.0),
    "r4-wide": (9007199254740993, 9007199254740995, 9007199254740997),
    "r5-huge": (123456789012345678, -7, 0.1),
    "r6-text-bool": (5, "abc", True),
    "r7-null-map": (-4, None, {"z": 9}),
}
_WIDE_HI_LO = ("9007199254740996", "9007199254740992")
_QUERY = (
    "fields k, greatest(a, b, c) as hi, least(a, b, c) as lo,"
    " greatest(-2.5, -7) as lit_hi, least(-2.5, -7) as lit_lo | sort k asc"
)


def _budget(ctx, ceiling: float = 240.0) -> float:
    """Seconds one wait may take: the check's remaining time less a teardown margin."""
    left = ctx.time_left()
    return ceiling if left is None else max(20.0, min(ceiling, left - 45.0))


def _numbers(values) -> list:
    """The operands greatest() and least() compare: numbers only, as doubles."""
    return [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool)]


def _remove(logs, group: str):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _results(logs, group: str, window, text: str) -> list:
    """Rows of a completed query as {field: value} without @ptr."""
    qid = logs.start_query(logGroupName=group, startTime=window[0], endTime=window[1],
                           queryString=text)["queryId"]
    stop = time.monotonic() + 60
    while True:
        got = logs.get_query_results(queryId=qid)
        if got["status"] not in ("Scheduled", "Running"):
            break
        assert time.monotonic() < stop, f"{text!r} did not finish in 60s; status {got['status']!r}"
        time.sleep(1)
    assert got["status"] == "Complete", f"{text!r} finished {got['status']!r}, not 'Complete'"
    return [{c["field"]: c["value"] for c in row if c["field"] != "@ptr"} for row in got["results"]]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """greatest() and least() pick each row's extreme across negative, fractional, tiny and wider-than-2^53
    operands as doubles, ignoring text, boolean, null and map operands; literal operands compare too.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqmax-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_remove(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName="operands")

    t0 = int(time.time() * 1000) - 60_000
    put = logs.put_log_events(logGroupName=group, logStreamName="operands", logEvents=[
        {"timestamp": t0 + i, "message": json.dumps({"k": k, "a": a, "b": b, "c": c})}
        for i, (k, (a, b, c)) in enumerate(_ROWS.items())
    ])
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"
    now = int(time.time())
    window = (now - 1800, now + 300)

    # Ingestion into Insights is asynchronous: wait until every planted row is searchable.
    deadline = time.monotonic() + _budget(ctx)
    while True:
        visible = _results(logs, group, window, "fields k")
        if len(visible) == len(_ROWS):
            break
        assert time.monotonic() < deadline, f"{len(visible)} of {len(_ROWS)} events searchable before the deadline"
        time.sleep(2)

    rows = {r.get("k"): r for r in _results(logs, group, window, _QUERY)}
    assert sorted(rows) == sorted(_ROWS), f"expected one row per planted key, got {sorted(rows)!r}"
    for k, operands in _ROWS.items():
        row, nums = rows[k], _numbers(operands)
        assert float(row.get("hi", "nan")) == max(nums), (
            f"{k}: greatest{operands!r} = {row.get('hi')!r}, expected {max(nums)!r}"
        )
        assert float(row.get("lo", "nan")) == min(nums), (
            f"{k}: least{operands!r} = {row.get('lo')!r}, expected {min(nums)!r}"
        )
        assert (row.get("lit_hi"), row.get("lit_lo")) == ("-2.5", "-7"), (
            f"{k}: greatest/least(-2.5, -7) = {(row.get('lit_hi'), row.get('lit_lo'))!r}, expected ('-2.5', '-7')"
        )
    wide = (rows["r4-wide"].get("hi"), rows["r4-wide"].get("lo"))
    assert wide == _WIDE_HI_LO, (
        f"greatest/least(2^53+1, 2^53+3, 2^53+5) = {wide!r}, expected the doubles {_WIDE_HI_LO!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
