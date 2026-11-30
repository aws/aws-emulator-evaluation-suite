"""update-account-settings-malformed-value-rejected."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "update-account-settings-malformed-value-rejected"
GROUP = "negative-classes"
SERVICES = ["kinesis"]


# sweep:never — its positive control enables MinimumThroughputBillingCommitment, a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """UpdateAccountSettings rejects a malformed MinimumThroughputBillingCommitment.Status with
    ValidationException and leaves the account's prior settings unchanged."""
    kinesis = ctx.client("kinesis")
    before = kinesis.describe_account_settings().get("MinimumThroughputBillingCommitment", {})

    bad_code = _error_code(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": "NOT_A_REAL_STATUS"}
        )
    )
    assert bad_code == "ValidationException", (
        f"expected ValidationException for a malformed Status, "
        f"got {bad_code!r}"
    )

    after_bad = kinesis.describe_account_settings().get("MinimumThroughputBillingCommitment", {})
    assert after_bad.get("Status") == before.get("Status"), (
        f"a rejected malformed Status must leave the commitment unchanged: "
        f"expected {before.get('Status')!r}, got {after_bad.get('Status')!r}"
    )

    # a structurally well-formed value is attempted next. On an account that
    # is opted in, this should succeed as a positive control; on an account
    # that is not opted in, it must be rejected with the *same* gate
    # (ValidationException), never a different/looser code -- and it must
    # never silently apply the change either way.
    well_formed_status = "DISABLED" if before.get("Status") != "DISABLED" else "ENABLED"
    # On a DISABLED account this positive control ENABLES a real billing commitment, and the
    # explicit restore further down only runs if every assertion after it holds. Register the
    # same restore as teardown immediately around the mutating call so a mid-check failure
    # cannot leave the commitment on. UpdateAccountSettings back to the prior status is the
    # documented reverse; requested inside the model's 24h minimum window it is scheduled rather
    # than refused (ENABLED_UNTIL_EARLIEST_ALLOWED_END), so residual exposure is at most 24h.
    ctx.on_cleanup(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": before.get("Status", "DISABLED")}
        )
    )
    good_code = _error_code(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": well_formed_status}
        )
    )
    after_good = kinesis.describe_account_settings().get("MinimumThroughputBillingCommitment", {})
    if good_code is None:
        assert after_good.get("Status") == well_formed_status, (
            f"a well-formed, accepted Status must be reflected on an independent describe: "
            f"expected {well_formed_status!r}, got {after_good.get('Status')!r}"
        )
        # restore the original status so the account is left as found
        kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": before.get("Status", "DISABLED")}
        )
    else:
        assert good_code == "ValidationException", (
            f"a well-formed Status rejected on a non-opted-in account must use the same "
            f"ValidationException gate as the malformed one, got {good_code!r}"
        )
        assert after_good.get("Status") == before.get("Status"), (
            f"a rejected well-formed Status must leave the commitment unchanged: "
            f"expected {before.get('Status')!r}, got {after_good.get('Status')!r}"
        )


def _error_code(fn) -> str | None:
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        response = getattr(exc, "response", None)
        if response is None:
            return None
        return response.get("Error", {}).get("Code")
    return None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
