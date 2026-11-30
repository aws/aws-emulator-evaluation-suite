"""update-stream-warm-throughput-on-provisioned-stream-must-fail."""
from __future__ import annotations

import time
from typing import Any

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-stream-warm-throughput-on-provisioned-stream-must-fail"
GROUP = "overly-permissive"
SERVICES = ["kinesis"]


# sweep:never — enabling MinimumThroughputBillingCommitment is a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """With the billing commitment enabled, UpdateStreamWarmThroughput on a PROVISIONED stream is
    rejected (not by the commitment gate) and leaves no WarmThroughput, while the same call on an
    ON_DEMAND stream is accepted and converges to CurrentMiBps=12."""
    kinesis = ctx.client("kinesis")

    # Without the commitment, UpdateStreamWarmThroughput is refused for every stream regardless
    # of mode, so the mode boundary could never be reached.
    kinesis.update_account_settings(MinimumThroughputBillingCommitment={"Status": "ENABLED"})
    # A disable inside the 24h minimum is scheduled (ENABLED_UNTIL_EARLIEST_ALLOWED_END), not
    # refused, so cost per run is bounded by that window.
    ctx.on_cleanup(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": "DISABLED"}
        )
    )
    _poll_until(
        lambda: kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]["Status"],
        lambda s: s == "ENABLED",
        timeout_s=30,
        interval_s=2,
    )

    provisioned_name = ctx.unique_name("sim2real-behav-warmprov-")
    kinesis.create_stream(StreamName=provisioned_name, ShardCount=1)
    ctx.on_cleanup(lambda: _safe_delete_stream(kinesis, provisioned_name))
    provisioned_summary = _wait_stream_active(kinesis, provisioned_name)
    provisioned_arn = provisioned_summary["StreamARN"]
    provisioned_mode = provisioned_summary["StreamModeDetails"]["StreamMode"]
    assert provisioned_mode == "PROVISIONED", (
        f"expected the freshly-created stream to be PROVISIONED, got {provisioned_mode!r}"
    )

    provisioned_error = _must_fail(
        lambda: kinesis.update_stream_warm_throughput(
            StreamARN=provisioned_arn, WarmThroughputMiBps=12
        )
    )
    provisioned_code = provisioned_error.get("Code")
    provisioned_message = provisioned_error.get("Message", "")
    assert provisioned_code in ("InvalidArgumentException", "ValidationException"), (
        f"expected UpdateStreamWarmThroughput on a PROVISIONED stream to be rejected with "
        f"InvalidArgumentException/ValidationException, got {provisioned_code!r} "
        f"({provisioned_message!r})"
    )
    # The rejection must come from the mode boundary, not the account-commitment gate.
    assert "commitment" not in provisioned_message.lower(), (
        f"PROVISIONED-mode rejection must not be the account-commitment gate in disguise "
        f"(commitment is ENABLED for this run): {provisioned_code!r} ({provisioned_message!r})"
    )

    after = kinesis.describe_stream_summary(StreamARN=provisioned_arn)["StreamDescriptionSummary"]
    warm = after.get("WarmThroughput") or {}
    current_mibps = warm.get("CurrentMiBps")
    target_mibps = warm.get("TargetMiBps")
    assert current_mibps in (None, 0) and target_mibps in (None, 0), (
        f"expected no WarmThroughput to have taken effect on the PROVISIONED stream, got "
        f"CurrentMiBps={current_mibps!r} TargetMiBps={target_mibps!r}"
    )

    # Positive control: the identical call on an ON_DEMAND stream is accepted.
    ondemand_name = ctx.unique_name("sim2real-behav-warmdemand-")
    kinesis.create_stream(
        StreamName=ondemand_name, StreamModeDetails={"StreamMode": "ON_DEMAND"}
    )
    ctx.on_cleanup(lambda: _safe_delete_stream(kinesis, ondemand_name))
    ondemand_summary = _wait_stream_active(kinesis, ondemand_name)
    ondemand_arn = ondemand_summary["StreamARN"]
    ondemand_mode = ondemand_summary["StreamModeDetails"]["StreamMode"]
    assert ondemand_mode == "ON_DEMAND", (
        f"expected the freshly-created stream to be ON_DEMAND, got {ondemand_mode!r}"
    )

    kinesis.update_stream_warm_throughput(StreamARN=ondemand_arn, WarmThroughputMiBps=12)
    # TargetMiBps is reported immediately but omitted once CurrentMiBps catches up, so the
    # terminal assertion is on CurrentMiBps.
    immediate = kinesis.describe_stream_summary(StreamARN=ondemand_arn)["StreamDescriptionSummary"]
    immediate_target = immediate.get("WarmThroughput", {}).get("TargetMiBps")
    assert immediate_target == 12, (
        f"expected the accepted WarmThroughputMiBps=12 to be reflected as TargetMiBps "
        f"immediately after the call, got {immediate_target!r} (summary={immediate!r}) -- the "
        f"PROVISIONED rejection above ({provisioned_code!r} {provisioned_message!r}) is only a "
        f"real mode boundary if the identical call succeeds here"
    )

    final = _poll_until(
        lambda: kinesis.describe_stream_summary(StreamARN=ondemand_arn)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE"
        and s.get("WarmThroughput", {}).get("CurrentMiBps") == 12,
        timeout_s=180,
        interval_s=5,
    )
    final_current = final["WarmThroughput"]["CurrentMiBps"]
    assert final_current == 12, (
        f"expected the ON_DEMAND stream's warm throughput to converge to CurrentMiBps=12 once "
        f"ACTIVE, got {final_current!r} (summary={final!r})"
    )


def _wait_stream_active(kinesis, stream_name: str, timeout_s: float = 180.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    summary = None
    while time.monotonic() < deadline:
        summary = kinesis.describe_stream_summary(StreamName=stream_name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        time.sleep(3)
    raise AssertionError(f"stream {stream_name} never became ACTIVE, last={summary}")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


def _must_fail(fn) -> dict[str, Any]:
    """Call fn(); return its botocore Error dict. An unexpected success raises."""
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001
        response = getattr(exc, "response", None)
        assert response is not None, f"expected a ClientError with a response, got {exc!r}"
        return response.get("Error", {})
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED: {result!r}")


def _safe_delete_stream(kinesis, stream_name: str) -> None:
    try:
        kinesis.delete_stream(StreamName=stream_name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
