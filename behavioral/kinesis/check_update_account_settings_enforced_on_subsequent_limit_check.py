"""update-account-settings-enforced-on-subsequent-limit-check."""
from __future__ import annotations


from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "update-account-settings-enforced-on-subsequent-limit-check"
GROUP = "server-side"
SERVICES = ["kinesis"]


# sweep:never — enabling MinimumThroughputBillingCommitment is a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """Enabling the minimum throughput billing commitment is either refused with ValidationException
    leaving Status DISABLED, or persisted as enabled with StartedAt on a separate
    DescribeAccountSettings call.
    """
    kinesis = ctx.client("kinesis")
    before = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]
    if before["Status"] != "DISABLED":
        # A commitment outlives its writer by about 24 hours; enabling cannot be graded over it.
        raise TimeoutError(
            f"the account already has a minimum throughput billing commitment in status "
            f"{before['Status']!r} that this check did not create; not graded"
        )

    try:
        kinesis.update_account_settings(MinimumThroughputBillingCommitment={"Status": "ENABLED"})
    except ClientError as exc:
        # An account not opted in to the commitment program is refused before anything is created.
        code = exc.response["Error"]["Code"]
        assert code == "ValidationException", (
            f"expected the not-opted-in gate to refuse enabling with ValidationException, "
            f"got {code!r}"
        )
        after_refused = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]
        assert after_refused["Status"] == "DISABLED", (
            "a refused UpdateAccountSettings call must leave no trace of the attempted enable; "
            f"subsequent describe shows Status={after_refused['Status']!r}"
        )
        return

    def _cleanup() -> None:
        kinesis.update_account_settings(MinimumThroughputBillingCommitment={"Status": "DISABLED"})

    ctx.on_cleanup(_cleanup)

    # Read back via a call distinct from the mutation to prove server-side persistence.
    after = kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]
    assert after["Status"] in ("ENABLED", "ENABLED_UNTIL_EARLIEST_ALLOWED_END"), (
        f"expected the commitment to be enforced as enabled on a subsequent describe, "
        f"got Status={after['Status']!r}"
    )
    assert "StartedAt" in after, "an enabled commitment must record when it started"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
