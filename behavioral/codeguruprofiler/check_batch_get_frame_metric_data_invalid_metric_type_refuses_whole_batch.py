"""batch-get-frame-metric-data-invalid-metric-type-refuses-whole-batch."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-frame-metric-data-invalid-metric-type-refuses-whole-batch"
GROUP = "data-plane"
SERVICES = ["codeguruprofiler"]

_PERIOD_MS = 300_000
_FRAME = "ledger.Posting.apply"
_FRAME_RUNNABLE = 45
_SIBLING = "ledger.Posting.audit"
_SIBLING_RUNNABLE = 15
_TOTAL_RUNNABLE = 60
_VALID_TYPE = "AggregatedRelativeTotalTime"
_BAD_TYPE = "AggregatedAbsoluteSelfTime"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it was answered: {result!r}")


def _wait_for_profile(ctx, cgp, group: str) -> None:
    """Return once GetProfile serves an aggregated 5-minute profile for ``group``."""
    left = ctx.time_left()
    _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 45.0))
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while True:
        try:
            cgp.get_profile(profilingGroupName=group, period="PT5M", accept="application/json")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no aggregated profile was served within {_budget_s:.0f}s")
        # aggregation takes minutes; back off so the poll stays well under the call budget
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One entry with an unknown metric type makes BatchGetFrameMetricData refuse the whole batch,
    with no answer for its valid entry, which the same batch answers once the type is valid.
    """
    cgp = ctx.client("codeguruprofiler")
    group = ctx.unique_name("sim2real-behav-cgp-fbad-")
    cgp.create_profiling_group(profilingGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cgp.delete_profiling_group(profilingGroupName=group),
                  "ResourceNotFoundException")
    )
    cgp.configure_agent(profilingGroupName=group, fleetInstanceId=ctx.unique_name("sim2real-node-"))

    closed_end = (int(time.time() * 1000) // _PERIOD_MS) * _PERIOD_MS
    closed_start = closed_end - _PERIOD_MS
    profile = {
        "start": closed_start,
        "end": closed_end,
        "callgraph": {
            "counts": {"RUNNABLE": _TOTAL_RUNNABLE},
            "children": {
                _FRAME: {"counts": {"RUNNABLE": _FRAME_RUNNABLE}},
                _SIBLING: {"counts": {"RUNNABLE": _SIBLING_RUNNABLE}},
            },
        },
    }
    cgp.post_agent_profile(
        profilingGroupName=group, agentProfile=json.dumps(profile).encode(),
        contentType="application/json",
    )
    _wait_for_profile(ctx, cgp, group)

    begin = datetime.fromtimestamp(closed_start / 1000, tz=timezone.utc)
    valid = {"frameName": _FRAME, "type": _VALID_TYPE, "threadStates": ["RUNNABLE"]}

    def _batch(entries):
        return cgp.batch_get_frame_metric_data(
            profilingGroupName=group, startTime=begin, endTime=begin + timedelta(minutes=5),
            targetResolution="PT5M", frameMetrics=entries,
        )

    control = _batch([valid])
    share = control["frameMetricData"][0]["values"][0]
    assert share is not None and abs(share - _FRAME_RUNNABLE / _TOTAL_RUNNABLE) < 1e-9, (
        f"expected the valid entry alone to be answered {_FRAME_RUNNABLE / _TOTAL_RUNNABLE}, "
        f"got {control['frameMetricData']!r}"
    )

    broken = dict(valid, frameName=_SIBLING, type=_BAD_TYPE)
    got = _refusal(lambda: _batch([valid, broken]))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_BAD_TYPE}' at 'frameMetrics.2.member.type' "
        f"failed to satisfy constraint: Member must satisfy enum value set: [{_VALID_TYPE}]",
    ), f"expected the whole batch refused naming entry 2's type, got {got!r}"

    restored = _batch([valid, dict(broken, type=_VALID_TYPE)])
    assert restored["unprocessedEndTimes"] == {}, (
        f"expected no unprocessed step once every entry is valid, got {restored['unprocessedEndTimes']!r}"
    )
    answered = {d["frameMetric"]["frameName"]: d["values"][0] for d in restored["frameMetricData"]}
    shares = {_FRAME: _FRAME_RUNNABLE / _TOTAL_RUNNABLE, _SIBLING: _SIBLING_RUNNABLE / _TOTAL_RUNNABLE}
    assert set(answered) == set(shares) and all(
        answered[k] is not None and abs(answered[k] - v) < 1e-9 for k, v in shares.items()
    ), f"expected both entries answered with their shares {shares!r}, got {answered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
