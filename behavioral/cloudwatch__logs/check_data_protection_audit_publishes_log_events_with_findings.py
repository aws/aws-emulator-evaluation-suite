"""data-protection-audit-publishes-log-events-with-findings."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-audit-publishes-log-events-with-findings"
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
    base = int(time.time() * 1000) - back_ms
    resp = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": base + i, "message": m} for i, m in enumerate(messages)],
    )
    assert not resp.get("rejectedLogEventsInfo"), f"events rejected: {resp['rejectedLogEventsInfo']!r}"
    return base


@tags("axis:happy-path", "cap:c3", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """With a data protection policy auditing EmailAddress, the two events carrying an address
    are masked and AWS/Logs LogEventsWithFindings, under dims DataProtectionOperation=Audit and
    LogGroupName, counts them."""
    logs, cw = ctx.client("logs"), ctx.client("cloudwatch")
    group = _make_group(ctx, logs, "sim2real-behav-dpfind-")
    ident = ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"]
    logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=json.dumps({
        "Name": "audit-mask", "Version": "2021-06-01", "Statement": [
            {"Sid": "audit", "DataIdentifier": ident, "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "mask", "DataIdentifier": ident, "Operation": {"Deidentify": {"MaskConfig": {}}}}]}))
    ctx.on_cleanup(_teardown(lambda: logs.delete_data_protection_policy(logGroupIdentifier=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="canary")
    arming_deadline = time.monotonic() + _budget_s(ctx, 180.0)

    def _canary_masked():
        _put(logs, group, "canary", ["canary jane@example.com"], back_ms=0)
        events = logs.get_log_events(logGroupName=group, logStreamName="canary", startFromHead=True)["events"]
        return events and "example.com" not in events[-1]["message"]

    _poll_until(_canary_masked, bool, deadline=arming_deadline, interval_s=5.0,
               description="the data protection policy masking live on the ingest path")
    logs.create_log_stream(logGroupName=group, logStreamName="s")
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    _put(logs, group, "s", ["mail jane@example.com", "no personal data", "and bob@example.org"], back_ms=0)

    def _get_s():
        return [e["message"] for e in logs.get_log_events(logGroupName=group, logStreamName="s", startFromHead=True)["events"]]

    masked = _poll_until(_get_s, lambda msgs: len(msgs) == 3, deadline=time.monotonic() + _budget_s(ctx, 90.0),
                         interval_s=3.0, description="control: GetLogEvents returns the three ingested events")
    assert "example.com" not in " ".join(masked) and "no personal data" in masked, f"control: masking gave {masked!r}"
    dims = [{"Name": "DataProtectionOperation", "Value": "Audit"}, {"Name": "LogGroupName", "Value": group}]
    total = _poll_until(
        lambda: sum(p["Sum"] for p in cw.get_metric_statistics(
            Namespace="AWS/Logs", MetricName="LogEventsWithFindings", Dimensions=dims, StartTime=start,
            EndTime=datetime.now(timezone.utc) + timedelta(minutes=5), Period=300, Statistics=["Sum"])["Datapoints"]),
        lambda s: s >= 2, deadline=time.monotonic() + _budget_s(ctx, _METRIC_WAIT_S), interval_s=5.0,
        description="LogEventsWithFindings Sum >= 2")
    assert total >= 2, f"LogEventsWithFindings Sum {total}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
