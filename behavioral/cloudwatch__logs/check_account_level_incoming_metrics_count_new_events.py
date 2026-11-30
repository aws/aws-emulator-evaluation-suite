"""account-level-incoming-metrics-count-new-events."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-level-incoming-metrics-count-new-events"
GROUP = "telemetry"
SERVICES = ['cloudwatch', 'logs']
#: The longest wait for a vended AWS/Logs metric to reach CloudWatch.
_METRIC_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll_until(probe, predicate, *, deadline: float, interval_s: float, description: str):
    """Bounded retry on an observable condition until the monotonic ``deadline``. RAISES on
    timeout, never returns its last value."""
    started = time.monotonic()
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))
    waited = round(time.monotonic() - started, 1)
    raise AssertionError(f"{description} not observed within {waited}s; last saw {last!r}")


def _make_group(ctx, logs, prefix: str, **kw) -> str:
    group = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK}, **kw)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    return group


def _put(logs, group: str, stream: str, messages, *, back_ms: int = 60_000) -> int:
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    base = int(time.time() * 1000) - back_ms
    resp = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": m} for i, m in enumerate(messages)],
    )
    assert not resp.get("rejectedLogEventsInfo"), f"events rejected: {resp['rejectedLogEventsInfo']!r}"
    return base


@tags("axis:happy-path", "cap:c3", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """AWS/Logs IncomingLogEvents and IncomingBytes are published without dimensions for the
    account, and that series covers at least the events this check wrote to its group."""
    logs, cw = ctx.client("logs"), ctx.client("cloudwatch")
    group = _make_group(ctx, logs, "sim2real-behav-acctin-")
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    lines = [f"account level line {i}" for i in range(4)]
    _put(logs, group, "s", lines, back_ms=0)

    def stat(metric, dims):
        pts = cw.get_metric_statistics(Namespace="AWS/Logs", MetricName=metric, Dimensions=dims, StartTime=start,
                                       EndTime=datetime.now(timezone.utc) + timedelta(minutes=5),
                                       Period=300, Statistics=["Sum"])["Datapoints"]
        return sum(p["Sum"] for p in pts)

    # One deadline for the three metric waits, so the assert, not the runner, ends the check.
    deadline = time.monotonic() + _budget_s(ctx, _METRIC_WAIT_S)
    per_group = _poll_until(lambda: stat("IncomingLogEvents", [{"Name": "LogGroupName", "Value": group}]),
                            lambda s: s >= len(lines), deadline=deadline, interval_s=5.0,
                            description="control: per-group IncomingLogEvents")
    acct_events = _poll_until(lambda: stat("IncomingLogEvents", []), lambda s: s >= per_group,
                              deadline=deadline, interval_s=5.0, description="account-level IncomingLogEvents")
    acct_bytes = _poll_until(lambda: stat("IncomingBytes", []),
                             lambda s: s >= sum(len(m.encode()) for m in lines),
                             deadline=deadline, interval_s=5.0, description="account-level IncomingBytes")
    assert acct_events >= len(lines) and acct_bytes > 0, f"account series events={acct_events} bytes={acct_bytes}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
