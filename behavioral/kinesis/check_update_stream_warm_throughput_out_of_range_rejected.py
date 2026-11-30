"""update-stream-warm-throughput-out-of-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config

from behavioral_harness import tags

CHECK = "update-stream-warm-throughput-out-of-range-rejected"
GROUP = "negative-classes"
SERVICES = ["kinesis"]


# sweep:never — enabling MinimumThroughputBillingCommitment is a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """UpdateStreamWarmThroughput far above the throughput ceiling fails with LimitExceededException
    (not a malformed-argument error), leaves TargetMiBps unchanged, and 10 MiBps still applies.
    """
    kinesis = ctx.client("kinesis")
    raw = _unvalidated_client(ctx, "kinesis")

    # UpdateStreamWarmThroughput cannot be exercised without the commitment enabled.
    kinesis.update_account_settings(MinimumThroughputBillingCommitment={"Status": "ENABLED"})
    # A disable inside the 24h minimum is scheduled (ENABLED_UNTIL_EARLIEST_ALLOWED_END), not
    # refused, so cost per run is bounded by that window.
    ctx.on_cleanup(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": "DISABLED"}
        )
    )
    _wait_commitment_status(ctx, "ENABLED")

    name = ctx.unique_name("sim2real-behav-warmtp-")
    kinesis.create_stream(
        StreamName=name,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        Tags={"sim2real": "ga-depth-kinesis"},
    )
    # The commitment cannot be disabled while a stream with warm throughput still exists, so
    # this teardown (run before the commitment revert) waits until the stream is gone.
    ctx.on_cleanup(lambda: _delete_stream_and_wait(kinesis, name))
    stream_arn = _wait_stream_active(ctx, name)

    before = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    original_target = (before.get("WarmThroughput") or {}).get("TargetMiBps")

    try:
        response = raw.update_stream_warm_throughput(
            StreamARN=stream_arn, WarmThroughputMiBps=1_000_000_000
        )
    except Exception as exc:  # noqa: BLE001
        code = _error_code(exc)
        assert code == "LimitExceededException", (
            f"expected LimitExceededException for WarmThroughputMiBps=1_000_000_000, got {code!r}"
        )
    else:
        raise AssertionError(
            "real AWS rejects a warm throughput target of 1_000_000_000 MiB/s as out of range, "
            f"but it SUCCEEDED and returned {response!r}"
        )

    after = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    after_target = (after.get("WarmThroughput") or {}).get("TargetMiBps")
    assert after_target == original_target, (
        f"warm throughput target changed despite the rejected request: expected it to remain "
        f"{original_target!r}, got {after_target!r}"
    )

    kinesis.update_stream_warm_throughput(StreamARN=stream_arn, WarmThroughputMiBps=10)
    final = _wait_warm_throughput(ctx, name, 10)
    assert final == 10, f"expected current warm throughput to settle at 10 MiBps, got {final!r}"


def _error_code(exc):
    resp = getattr(exc, "response", None)
    if resp is None:
        return None
    return resp.get("Error", {}).get("Code")


def _unvalidated_client(ctx, service):
    """A ctx client with client-side parameter validation disabled, so an out-of-range value
    reaches the service."""
    return ctx.client(service, config=Config(parameter_validation=False))


def _wait_commitment_status(ctx, expected, timeout_s=60.0):
    kinesis = ctx.client("kinesis")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]["Status"]
        if last == expected:
            return
        time.sleep(2)
    raise AssertionError(f"commitment status never reached {expected}, last={last}")


def _wait_stream_active(ctx, name, timeout_s=120.0):
    kinesis = ctx.client("kinesis")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        desc = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if desc["StreamStatus"] == "ACTIVE":
            return desc["StreamARN"]
        time.sleep(2)
    raise AssertionError(f"stream {name} never became ACTIVE")


def _delete_stream_and_wait(kinesis, name, timeout_s=300.0):
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except kinesis.exceptions.ResourceNotFoundException:
            return
        time.sleep(5)
    raise AssertionError(f"stream {name} still exists {timeout_s:.0f}s after DeleteStream")


def _wait_warm_throughput(ctx, name, expected, timeout_s=240.0):
    # TargetMiBps is transient: AWS omits it once scaling completes, leaving only CurrentMiBps.
    kinesis = ctx.client("kinesis")
    deadline = time.monotonic() + timeout_s
    last = None
    last_desc = None
    while time.monotonic() < deadline:
        desc = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        last_desc = desc
        last = (desc.get("WarmThroughput") or {}).get("CurrentMiBps")
        if desc["StreamStatus"] == "ACTIVE" and last == expected:
            return last
        time.sleep(2)
    raise AssertionError(
        f"warm throughput current MiBps never reached {expected}, last={last}; "
        f"last full StreamDescriptionSummary={last_desc!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
