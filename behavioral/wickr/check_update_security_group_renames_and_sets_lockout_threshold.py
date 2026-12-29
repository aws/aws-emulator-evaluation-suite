"""update-security-group-renames-and-sets-lockout-threshold."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-security-group-renames-and-sets-lockout-threshold"
GROUP = "security-groups"
SERVICES = ["wickr"]

# Wickr is served from us-east-1 and not from every Region a run may target.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(wickr, network_id: str) -> dict:
    """Every security group of the network by id, across all pages."""
    groups, token = {}, None
    while True:
        page = wickr.list_security_groups(networkId=network_id, **({"nextToken": token} if token else {}))
        groups.update({g["id"]: g for g in page.get("securityGroups", [])})
        token = page.get("nextToken")
        if not token:
            return groups


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateSecurityGroup's new name and lockout threshold are what GetSecurityGroup and
    ListSecurityGroups then report for that group, while the network's default group keeps its own.

    Reference: https://docs.aws.amazon.com/wickr/latest/APIReference/API_UpdateSecurityGroup.html
    """
    wickr = ctx.client("wickr", region=_REGION)
    network_name = ctx.unique_name("sim2real")[:20]
    first_name = ctx.unique_name("sim2real-sg")
    second_name = ctx.unique_name("sim2real-sg-renamed")

    network_id = wickr.create_network(networkName=network_name, accessLevel="STANDARD")["networkId"]
    ctx.on_cleanup(_teardown(lambda: wickr.delete_network(networkId=network_id)))
    assert re.fullmatch(r"[0-9]{8}", network_id), (
        f"expected an eight-digit network id, got one of length {len(network_id)}"
    )

    group = wickr.create_security_group(
        networkId=network_id, name=first_name, securityGroupSettings={}
    )["securityGroup"]
    group_id = group["id"]
    ctx.on_cleanup(
        _teardown(lambda: wickr.delete_security_group(networkId=network_id, groupId=group_id))
    )
    assert re.fullmatch(r"\S+", group_id), "expected a non-empty security group id without spaces"
    assert group["name"] == first_name and group["isDefault"] is False, (
        f"expected a non-default group named as created, got {group!r}"
    )
    before = _listed(wickr, network_id)
    defaults = {gid: g for gid, g in before.items() if g["isDefault"]}
    assert len(defaults) == 1, f"expected exactly one default group, got {len(defaults)}"
    default_id, default_group = next(iter(defaults.items()))
    assert default_id != group_id, "the created group carries the default group's id"
    default_threshold = default_group["securityGroupSettings"].get("lockoutThreshold")
    created = group["securityGroupSettings"]
    # The lockout threshold must stay above the device lockout count, so raise it past both.
    threshold = max(created.get("lockoutThreshold") or 0, created.get("forceDeviceLockout") or 0) + 1

    wickr.update_security_group(
        networkId=network_id,
        groupId=group_id,
        name=second_name,
        securityGroupSettings={"lockoutThreshold": threshold},
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        read = wickr.get_security_group(networkId=network_id, groupId=group_id)["securityGroup"]
        if read["name"] == second_name:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"GetSecurityGroup never showed the new name; last {read['name']!r}")
        time.sleep(2)
    assert read["securityGroupSettings"].get("lockoutThreshold") == threshold, (
        f"expected lockoutThreshold {threshold} after the update, got {read['securityGroupSettings']!r}"
    )

    while True:
        after = _listed(wickr, network_id)
        if group_id in after and after[group_id]["name"] == second_name:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListSecurityGroups never showed the renamed group; listed {sorted(after)!r}"
            )
        time.sleep(2)
    assert after[group_id]["securityGroupSettings"].get("lockoutThreshold") == threshold, (
        f"ListSecurityGroups reports settings {after[group_id]['securityGroupSettings']!r}"
    )
    assert after[default_id]["name"] == default_group["name"], (
        f"the default group was renamed to {after[default_id]['name']!r}"
    )
    assert after[default_id]["securityGroupSettings"].get("lockoutThreshold") == default_threshold, (
        f"the default group's lockoutThreshold moved to "
        f"{after[default_id]['securityGroupSettings'].get('lockoutThreshold')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
