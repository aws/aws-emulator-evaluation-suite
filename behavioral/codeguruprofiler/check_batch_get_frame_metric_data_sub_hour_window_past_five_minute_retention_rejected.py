"""batch-get-frame-metric-data-sub-hour-window-past-five-minute-retention-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-frame-metric-data-sub-hour-window-past-five-minute-retention-rejected"
GROUP = "data-plane"
SERVICES = ["codeguruprofiler"]

# five-minute aggregates are kept 15 days and hourly ones 60 days; these ages sit on either side
_RECENT_DAYS = 3
_EXPIRED_DAYS = 20
_FRAME = {"frameName": "billing.Invoice.render", "type": "AggregatedRelativeTotalTime",
          "threadStates": ["RUNNABLE"]}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _refusal(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; raises if it is answered."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got resolution {got.get('resolution')!r}")


def _stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Past five-minute retention a PT5M request falls back to hourly steps from the next whole hour,
    so a window inside one hour is refused with ValidationException; a recent one is answered at PT5M.

    Reference: https://docs.aws.amazon.com/codeguru/latest/profiler-ug/data-protection.html
    Reference: https://docs.aws.amazon.com/codeguru/latest/profiler-api/API_BatchGetFrameMetricData.html
    """
    cgp = ctx.client("codeguruprofiler")
    group = ctx.unique_name("sim2real-behav-cgp-fret-")
    cgp.create_profiling_group(profilingGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: cgp.delete_profiling_group(profilingGroupName=g),
                  "ResourceNotFoundException")
    )

    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)

    def _ask(start: datetime, end: datetime):
        return cgp.batch_get_frame_metric_data(
            profilingGroupName=group, startTime=start, endTime=end,
            targetResolution="PT5M", frameMetrics=[_FRAME],
        )

    recent = hour - timedelta(days=_RECENT_DAYS) + timedelta(minutes=5)
    fresh = _ask(recent, recent + timedelta(minutes=30))
    assert fresh["resolution"] == "PT5M", f"expected PT5M steps, got {fresh['resolution']!r}"
    fresh_steps = [s["value"] for s in fresh["endTimes"]]
    assert fresh_steps == [recent + timedelta(minutes=5 * i) for i in range(7)], (
        f"expected 5-minute steps across the recent window, got {[str(s) for s in fresh_steps]!r}"
    )

    expired = hour - timedelta(days=_EXPIRED_DAYS) + timedelta(minutes=5)
    next_hour = expired.replace(minute=0) + timedelta(hours=1)
    wide = _ask(expired, expired + timedelta(hours=2))
    assert wide["resolution"] == "PT1H", (
        f"expected an expired PT5M request to fall back to PT1H, got {wide['resolution']!r}"
    )
    assert wide["startTime"] == next_hour, (
        f"expected the hourly series to start at {next_hour.isoformat()}, got {wide['startTime']!r}"
    )
    wide_steps = [s["value"] for s in wide["endTimes"]]
    assert wide_steps == [next_hour, next_hour + timedelta(hours=1)], (
        f"expected two hourly steps, got {[str(s) for s in wide_steps]!r}"
    )
    assert wide["unprocessedEndTimes"] == {}, (
        f"expected no unprocessed step, got {wide['unprocessedEndTimes']!r}"
    )

    narrow_end = expired + timedelta(minutes=30)
    code, msg = _refusal(lambda: _ask(expired, narrow_end))
    assert (code, msg) == (
        "ValidationException",
        f"Interval start time ({_stamp(next_hour)}) must be before end time ({_stamp(narrow_end)})",
    ), f"expected the sub-hour expired window refused, got {code!r}: {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
