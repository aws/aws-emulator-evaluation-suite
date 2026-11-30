"""update-stream-warm-throughput-applied-to-describe."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-stream-warm-throughput-applied-to-describe"
GROUP = "state-machine"
SERVICES = ["kinesis"]


# sweep:never — enabling MinimumThroughputBillingCommitment is a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """UpdateStreamWarmThroughput's value is reported back by DescribeStreamSummary: CurrentMiBps
    converges to the request, and TargetMiBps never disagrees with it whenever it appears.
    """
    kinesis = ctx.client("kinesis")

    # WarmThroughput only surfaces with MinimumThroughputBillingCommitment enabled; revert only
    # what this check enabled (a disable inside the 24h minimum is scheduled, not refused).
    prior_status = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"].get("Status")
    if prior_status not in ("ENABLED", "ENABLED_UNTIL_EARLIEST_ALLOWED_END"):
        try:
            kinesis.update_account_settings(MinimumThroughputBillingCommitment={"Status": "ENABLED"})
        except ClientError as exc:
            raise AssertionError(
                "MinimumThroughputBillingCommitment could not be enabled "
                f"({exc.response.get('Error', {}).get('Code')}); WarmThroughput can never "
                "surface in DescribeStreamSummary for this account"
            ) from exc
        ctx.on_cleanup(
            lambda: kinesis.update_account_settings(
                MinimumThroughputBillingCommitment={"Status": "DISABLED"}
            )
        )
        _wait_commitment_status(ctx, "ENABLED")

    name = ctx.unique_name("sim2real-kinstrm-")
    kinesis.create_stream(StreamName=name, StreamModeDetails={"StreamMode": "ON_DEMAND"})
    ctx.on_cleanup(lambda: _delete_stream_ignore_missing(ctx, name))
    _wait_stream_status(ctx, name, {"ACTIVE"}, timeout_s=180)
    stream_arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]

    target_mibps = 5
    kinesis.update_stream_warm_throughput(StreamARN=stream_arn, WarmThroughputMiBps=target_mibps)

    # AWS omits TargetMiBps once the stream has converged, so it is only a transient signal;
    # CurrentMiBps is the durable proof that the requested value was applied.
    deadline = time.monotonic() + 180
    warm: dict = {}
    converged = None
    while time.monotonic() < deadline:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            warm = summary.get("WarmThroughput") or {}
            target_seen = warm.get("TargetMiBps")
            if target_seen is not None:
                assert target_seen == target_mibps, (
                    f"WarmThroughput.TargetMiBps={target_seen} disagrees with the requested "
                    f"WarmThroughputMiBps={target_mibps} while the update is in flight"
                )
            if warm.get("CurrentMiBps") == target_mibps:
                converged = warm
                break
        time.sleep(3)
    assert converged is not None, (
        f"WarmThroughput.CurrentMiBps never converged to {target_mibps} within 180s "
        f"(last WarmThroughput={warm!r})"
    )
    assert converged["CurrentMiBps"] == target_mibps, (
        f"expected CurrentMiBps={target_mibps}, got {converged!r}"
    )


def _wait_commitment_status(ctx, expected: str, timeout_s: float = 60.0) -> None:
    kinesis = ctx.client("kinesis")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]["Status"]
        if last == expected:
            return
        time.sleep(2)
    raise AssertionError(f"commitment status never reached {expected!r}, last={last!r}")


def _delete_stream_ignore_missing(ctx, name: str) -> None:
    try:
        ctx.client("kinesis").delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_stream_status(ctx, name: str, target_statuses, timeout_s: float = 180.0) -> str:
    kinesis = ctx.client("kinesis")
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamStatus"]
        if status in target_statuses:
            return status
        time.sleep(3)
    raise AssertionError(f"stream {name} did not reach {target_statuses} in {timeout_s}s (last={status})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
