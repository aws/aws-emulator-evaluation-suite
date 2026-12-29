"""security-group-federation-mode-outside-values-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-federation-mode-outside-values-rejected"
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


def _federation_mode(wickr, network_id: str, group_id: str):
    group = wickr.get_security_group(networkId=network_id, groupId=group_id)["securityGroup"]
    return group["securityGroupSettings"].get("federationMode")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group update naming federation mode 3 or -1 is refused and leaves the stored mode
    as it was, while modes 2 (restricted to permitted networks, here none) and 0 are accepted and read back.
    """
    # Wickr is offered only in us-east-1.
    wickr = ctx.client("wickr", region="us-east-1")

    network_name = ctx.unique_name("sim2realbehav")[:20]
    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))

    group_name = ctx.unique_name("sim2real-behav-fedmode-")
    group_id = wickr.create_security_group(
        networkId=network_id, name=group_name, securityGroupSettings={}
    )["securityGroup"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: wickr.delete_security_group(networkId=network_id, groupId=group_id))
    )
    stored = _federation_mode(wickr, network_id, group_id)
    assert stored in (0, 1, 2), f"a new group reads federationMode {stored!r}, expected one of 0, 1, 2"

    for mode in (3, -1):
        try:
            wickr.update_security_group(
                networkId=network_id, groupId=group_id, securityGroupSettings={"federationMode": mode}
            )
        except ClientError as exc:
            err = exc.response["Error"]
            assert err["Code"] == "BadRequestError", (
                f"federationMode {mode} refused with {err['Code']!r}, expected BadRequestError"
            )
            assert err["Message"] == "invalid value for federationMode", (
                f"federationMode {mode} refused with message {err['Message']!r}"
            )
        else:
            raise AssertionError(f"an update naming federationMode {mode} was accepted")
        after_refusal = _federation_mode(wickr, network_id, group_id)
        assert after_refusal == stored, (
            f"the refused update to {mode} moved federationMode from {stored!r} to {after_refusal!r}"
        )

    for mode in (2, 0):
        wickr.update_security_group(
            networkId=network_id, groupId=group_id, securityGroupSettings={"federationMode": mode}
        )
        accepted = _federation_mode(wickr, network_id, group_id)
        assert accepted == mode, f"federationMode read back {accepted!r} after setting {mode}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
