"""disable-enhanced-monitoring-metric-list-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-enhanced-monitoring-metric-list-bounds-rejected"
GROUP = "input-validation"
SERVICES = ["kinesis"]

SEVEN = [
    "IncomingBytes",
    "IncomingRecords",
    "OutgoingBytes",
    "OutgoingRecords",
    "WriteProvisionedThroughputExceeded",
    "ReadProvisionedThroughputExceeded",
    "IteratorAgeMilliseconds",
]


def _refusal(call):
    """Run ``call`` and return its (code, message); an accepted call is itself a failure."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call was accepted where a refusal was expected")


def _await_active(kinesis, name, budget_s=180.0):
    """Poll until ACTIVE and return the stream summary."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream stayed {summary['StreamStatus']!r} for {budget_s}s, expected ACTIVE"
            )
        time.sleep(2)


def _drop_stream(kinesis, name):
    """Delete the stream and wait until DescribeStreamSummary no longer finds it."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _enabled(summary):
    return sorted(m for e in summary["EnhancedMonitoring"] for m in e["ShardLevelMetrics"])


def _await_metrics(kinesis, name, want, budget_s=180.0):
    """Poll until the stream is ACTIVE with exactly ``want`` shard-level metrics enabled."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = _await_active(kinesis, name, budget_s)
        have = _enabled(summary)
        if have == sorted(want):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"enabled metrics are {have!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisableEnhancedMonitoring refuses ShardLevelMetrics lists of 0 and 8 entries with
    ValidationException and leaves monitoring as it was; a list of exactly 7 disables them all."""
    kinesis = ctx.client("kinesis")
    # Without client-side checks, so the empty list reaches the service.
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-kds-monbounds-")
    kinesis.create_stream(
        StreamName=name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    _await_active(kinesis, name)

    on = ["IncomingBytes", "OutgoingRecords"]
    kinesis.enable_enhanced_monitoring(StreamName=name, ShardLevelMetrics=on)
    _await_metrics(kinesis, name, on)

    eight = ["ALL", *SEVEN]
    got = _refusal(
        lambda: kinesis.disable_enhanced_monitoring(StreamName=name, ShardLevelMetrics=eight)
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(eight)}]' at 'shardLevelMetrics' "
        "failed to satisfy constraint: Member must have length less than or equal to 7",
    )
    assert got == expected, f"8-entry list: expected {expected!r}, got {got!r}"

    got = _refusal(lambda: raw.disable_enhanced_monitoring(StreamName=name, ShardLevelMetrics=[]))
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[]' at 'shardLevelMetrics' failed to satisfy "
        "constraint: Member must have length greater than or equal to 1",
    )
    assert got == expected, f"empty list: expected {expected!r}, got {got!r}"

    kept = _enabled(_await_active(kinesis, name))
    assert kept == sorted(on), f"refused disables changed enabled metrics to {kept!r}"

    kinesis.disable_enhanced_monitoring(StreamName=name, ShardLevelMetrics=SEVEN)
    _await_metrics(kinesis, name, [])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
