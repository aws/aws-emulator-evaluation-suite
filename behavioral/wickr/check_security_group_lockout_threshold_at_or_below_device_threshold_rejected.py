"""security-group-lockout-threshold-at-or-below-device-threshold-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-lockout-threshold-at-or-below-device-threshold-rejected"
GROUP = "security-groups"
SERVICES = ["wickr"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _thresholds(wickr, network_id: str, group_id: str) -> tuple[int, int]:
    group = wickr.get_security_group(networkId=network_id, groupId=group_id)["securityGroup"]
    settings = group["securityGroupSettings"]
    return settings["lockoutThreshold"], settings["forceDeviceLockout"]


def _assert_refused(wickr, network_id: str, group_id: str, value: int) -> None:
    try:
        wickr.update_security_group(
            networkId=network_id, groupId=group_id, securityGroupSettings={"lockoutThreshold": value}
        )
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == "ValidationError", (
            f"threshold {value} refused with {err['Code']!r}, expected ValidationError"
        )
        expected = (
            "New account suspension threshold must be greater than the current device "
            "suspension threshold."
        )
        assert err["Message"] == expected, f"threshold {value} refused with message {err['Message']!r}"
    else:
        raise AssertionError(f"an update setting lockoutThreshold to {value} was accepted")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lockout threshold equal to the device reset threshold, or of one attempt, is refused and
    leaves the stored threshold unchanged; one above the device threshold is accepted and read back.
    """
    # Wickr is offered only in us-east-1.
    wickr = ctx.client("wickr", region="us-east-1")

    network_name = ctx.unique_name("sim2realbehav")[:20]
    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))

    group_name = ctx.unique_name("sim2real-behav-lockmin-")
    group_id = wickr.create_security_group(
        networkId=network_id, name=group_name, securityGroupSettings={}
    )["securityGroup"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: wickr.delete_security_group(networkId=network_id, groupId=group_id))
    )
    stored, device = _thresholds(wickr, network_id, group_id)
    assert device > 1, f"a new group reads forceDeviceLockout {device!r}, expected more than 1"
    assert stored > device, (
        f"a new group reads lockoutThreshold {stored!r}, not above forceDeviceLockout {device!r}"
    )

    for value in (device, 1):
        _assert_refused(wickr, network_id, group_id, value)
        after_refusal = _thresholds(wickr, network_id, group_id)
        assert after_refusal == (stored, device), (
            f"the refused update to {value} moved the thresholds from {(stored, device)!r} "
            f"to {after_refusal!r}"
        )

    # Move off device + 1 first, so reading it back shows the update took effect.
    raised = max(stored, device + 1) + 1
    for value in (raised, device + 1):
        wickr.update_security_group(
            networkId=network_id, groupId=group_id, securityGroupSettings={"lockoutThreshold": value}
        )
        accepted = _thresholds(wickr, network_id, group_id)
        assert accepted == (value, device), (
            f"after setting lockoutThreshold {value} the thresholds read {accepted!r}, "
            f"expected {(value, device)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
