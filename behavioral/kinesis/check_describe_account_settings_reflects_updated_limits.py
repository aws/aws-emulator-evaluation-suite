"""describe-account-settings-reflects-updated-limits."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "describe-account-settings-reflects-updated-limits"
GROUP = "server-side"
SERVICES = ["kinesis"]


# sweep:never — enabling MinimumThroughputBillingCommitment is a commitment no API can cancel: ~24 hours of minimum-throughput billing
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control", "resource:account-singleton:kinesis-account-settings", "sweep:never")
def run(ctx) -> None:
    """A value set via UpdateAccountSettings is subsequently reported by DescribeAccountSettings,
    proving server-side persistence and enforcement of account-level policy (not just an echo of
    the request)."""
    kinesis = ctx.client("kinesis")

    def probe():
        return kinesis.describe_account_settings()["MinimumThroughputBillingCommitment"]

    enable_resp = kinesis.update_account_settings(
        MinimumThroughputBillingCommitment={"Status": "ENABLED"}
    )
    # Revert the account-level billing commitment, registered immediately after the call that
    # incurs it: the disable below is part of the behaviour under test and only runs if every
    # assertion between here and there holds, so without this teardown a mid-check failure would
    # leave a real commitment ENABLED indefinitely. Requesting DISABLED inside the model's 24h
    # minimum window is not refused; it schedules the end (ENABLED_UNTIL_EARLIEST_ALLOWED_END),
    # so the residual cost per run is at most that 24h window.
    ctx.on_cleanup(
        lambda: kinesis.update_account_settings(
            MinimumThroughputBillingCommitment={"Status": "DISABLED"}
        )
    )
    assert enable_resp["MinimumThroughputBillingCommitment"]["Status"] == "ENABLED"

    # Server-side persistence: a fresh DescribeAccountSettings call (not the mutation response)
    # reflects the value we just set.
    committed = _poll_until(probe, lambda c: c["Status"] == "ENABLED", timeout_s=30, interval_s=2)
    assert committed["Status"] == "ENABLED"
    assert committed.get("StartedAt") is not None

    # Attempting to disable before the minimum commitment window ends does not error outright;
    # per the documented state machine (DISABLED -> ENABLED -> ENABLED_UNTIL_EARLIEST_ALLOWED_END
    # -> DISABLED) the service instead schedules the disable and reports the intermediate status.
    disable_resp = kinesis.update_account_settings(
        MinimumThroughputBillingCommitment={"Status": "DISABLED"}
    )
    assert (
        disable_resp["MinimumThroughputBillingCommitment"]["Status"]
        == "ENABLED_UNTIL_EARLIEST_ALLOWED_END"
    )

    scheduled = _poll_until(
        probe, lambda c: c["Status"] == "ENABLED_UNTIL_EARLIEST_ALLOWED_END", timeout_s=30, interval_s=2
    )
    assert scheduled["EarliestAllowedEndAt"] is not None


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
