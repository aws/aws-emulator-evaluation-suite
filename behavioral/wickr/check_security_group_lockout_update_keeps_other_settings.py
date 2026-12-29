"""security-group-lockout-update-keeps-other-settings."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-lockout-update-keeps-other-settings"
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


def _settings(wickr, network_id: str, group_id: str) -> dict:
    return wickr.get_security_group(networkId=network_id, groupId=group_id)["securityGroup"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating only a group's lockout threshold changes that one setting: the group's name and
    every other setting read back as before, and the network's default group keeps its threshold.
    """
    # Wickr is offered only in us-east-1.
    wickr = ctx.client("wickr", region="us-east-1")

    network_name = ctx.unique_name("sim2realbehav")[:20]
    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))

    groups = wickr.list_security_groups(networkId=network_id)["securityGroups"]
    default_ids = [g["id"] for g in groups if g["isDefault"]]
    assert len(default_ids) == 1, f"a new network lists {len(default_ids)} default groups, expected 1"
    default_id = default_ids[0]

    group_name = ctx.unique_name("sim2real-behav-lockout-")
    group_id = wickr.create_security_group(
        networkId=network_id, name=group_name, securityGroupSettings={}
    )["securityGroup"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: wickr.delete_security_group(networkId=network_id, groupId=group_id))
    )

    before = _settings(wickr, network_id, group_id)
    default_before = _settings(wickr, network_id, default_id)["securityGroupSettings"]
    old_threshold = before["securityGroupSettings"]["lockoutThreshold"]
    # The account threshold must stay above the device threshold, so raise it by one.
    new_threshold = old_threshold + 1

    wickr.update_security_group(
        networkId=network_id,
        groupId=group_id,
        securityGroupSettings={"lockoutThreshold": new_threshold},
    )

    after = _settings(wickr, network_id, group_id)
    assert after["name"] == group_name, f"group name read back {after['name']!r}, expected {group_name!r}"
    got = after["securityGroupSettings"]
    assert got["lockoutThreshold"] == new_threshold, (
        f"lockoutThreshold read back {got['lockoutThreshold']!r}, expected {new_threshold!r}"
    )
    old = before["securityGroupSettings"]
    changed = sorted(k for k in set(old) | set(got) if k != "lockoutThreshold" and old.get(k) != got.get(k))
    assert not changed, f"updating only lockoutThreshold also changed settings {changed!r}"

    default_after = _settings(wickr, network_id, default_id)["securityGroupSettings"]
    assert default_after["lockoutThreshold"] == default_before["lockoutThreshold"], (
        f"default group lockoutThreshold moved from {default_before['lockoutThreshold']!r} "
        f"to {default_after['lockoutThreshold']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
