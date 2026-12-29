"""firewall-created-without-policy-change-protection-flag-accepts-policy-swap."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-created-without-policy-change-protection-flag-accepts-policy-swap"
GROUP = "firewall-defaults"
SERVICES = ["network-firewall"]

_READY_WAIT_S = 900
_FIREWALL_GONE_WAIT_S = 900
_ENI_DRAIN_WAIT_S = 420
_POLICY_FREE_WAIT_S = 420
_COUNT_SETTLE_WAIT_S = 180
_STATELESS_ONLY = {
    "StatelessDefaultActions": ["aws:forward_to_sfe"],
    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _free_policy_then_delete(nfw, arn: str, budget_s: float) -> None:
    """Delete the policy once no firewall counts as associated with it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            held = nfw.describe_firewall_policy(FirewallPolicyArn=arn)[
                "FirewallPolicyResponse"].get("NumberOfAssociations", 0)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not held:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"policy still has {held} association(s) after {budget_s}s")
        time.sleep(2)
    try:
        nfw.delete_firewall_policy(FirewallPolicyArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _zone(ec2) -> str:
    found = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert found, "no available Availability Zone in the region"
    return found[0]


def _drop_subnet(ec2, subnet_id: str, budget_s: float) -> None:
    # The endpoint's interface can linger after the firewall is gone; wait it out, then delete.
    deadline = time.monotonic() + budget_s
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"subnet interfaces did not drain within {budget_s}s")
        time.sleep(2)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _status(nfw, arn: str) -> str:
    return nfw.describe_firewall(FirewallArn=arn)["FirewallStatus"]["Status"]


def _until_ready(nfw, arn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while (status := _status(nfw, arn)) != "READY":
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall status {status!r} after {budget_s}s, expected READY")
        time.sleep(2)


def _until_absent(nfw, arn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nfw.describe_firewall(FirewallArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall still present {budget_s}s after DeleteFirewall")
        time.sleep(2)


def _destroy(ctx, nfw, arn: str) -> None:
    try:
        fw = nfw.describe_firewall(FirewallArn=arn)["Firewall"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if fw["DeleteProtection"]:
        nfw.update_firewall_delete_protection(FirewallArn=arn, DeleteProtection=False)
    try:
        nfw.delete_firewall(FirewallArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_absent(nfw, arn, _cap(ctx, _FIREWALL_GONE_WAIT_S))


def _arn_pattern(ctx, kind: str, name: str) -> str:
    """What a Network Firewall ``kind`` ARN named ``name`` in this account and Region reads."""
    return (rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{kind}/{re.escape(name)}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A firewall created with FirewallPolicyChangeProtection left out reads it as False, so
    AssociateFirewallPolicy moves it to another policy without first lifting any protection.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateFirewall.html
    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_AssociateFirewallPolicy.html
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    base = ctx.unique_name("sim2real-nfw-fpcdef-")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marker + [{"Key": "Name", "Value": base}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), "CreateVpc answered an id not of the vpc- form"

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.8.0/26", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _drop_subnet(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), "CreateSubnet answered an id not of the subnet- form"

    first = nfw.create_firewall_policy(
        FirewallPolicyName=base + "-one", FirewallPolicy=_STATELESS_ONLY, Tags=marker,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda p=first: _free_policy_then_delete(nfw, p, _cap(ctx, _POLICY_FREE_WAIT_S)))
    second = nfw.create_firewall_policy(
        FirewallPolicyName=base + "-two", FirewallPolicy=_STATELESS_ONLY, Tags=marker,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda p=second: _free_policy_then_delete(nfw, p, _cap(ctx, _POLICY_FREE_WAIT_S)))
    for arn, sent in ((first, base + "-one"), (second, base + "-two")):
        assert re.fullmatch(_arn_pattern(ctx, "firewall-policy", sent), arn), (
            f"CreateFirewallPolicy {sent!r} answered an ARN that is not this account's "
            f"firewall-policy/<name>"
        )
    assert first != second, "the two policies were given the same ARN"

    made = nfw.create_firewall(
        FirewallName=base, FirewallPolicyArn=first, VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": subnet_id}], Tags=marker,
    )
    firewall_arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda a=firewall_arn: _destroy(ctx, nfw, a))
    assert re.fullmatch(_arn_pattern(ctx, "firewall", base), firewall_arn), (
        "CreateFirewall answered an ARN that is not this account's firewall/<name>"
    )

    assert made["Firewall"]["FirewallPolicyChangeProtection"] is False, (
        f"CreateFirewall without FirewallPolicyChangeProtection answered "
        f"{made['Firewall']['FirewallPolicyChangeProtection']!r}, expected False"
    )

    _until_ready(nfw, firewall_arn, _cap(ctx, _READY_WAIT_S))
    before = nfw.describe_firewall(FirewallArn=firewall_arn)
    assert before["Firewall"]["FirewallPolicyChangeProtection"] is False, (
        f"DescribeFirewall read FirewallPolicyChangeProtection="
        f"{before['Firewall']['FirewallPolicyChangeProtection']!r} once READY, expected False"
    )
    assert before["Firewall"]["FirewallPolicyArn"] == first, (
        "the READY firewall does not name the policy it was created with"
    )

    swapped = nfw.associate_firewall_policy(
        FirewallArn=firewall_arn, FirewallPolicyArn=second, UpdateToken=before["UpdateToken"],
    )
    assert swapped["FirewallPolicyArn"] == second, (
        "AssociateFirewallPolicy answered with a policy other than the one it was given"
    )
    assert swapped["UpdateToken"] != before["UpdateToken"], (
        "AssociateFirewallPolicy returned the update token it was handed, not a new one"
    )

    deadline = time.monotonic() + _cap(ctx, _COUNT_SETTLE_WAIT_S)
    while True:
        after = nfw.describe_firewall(FirewallArn=firewall_arn)["Firewall"]
        if after["FirewallPolicyArn"] == second or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after["FirewallPolicyArn"] == second, (
        "DescribeFirewall still names the first policy after AssociateFirewallPolicy succeeded"
    )
    assert after["FirewallPolicyChangeProtection"] is False, (
        f"the policy swap changed FirewallPolicyChangeProtection to "
        f"{after['FirewallPolicyChangeProtection']!r}"
    )
    # Association counts on the policies are read until they settle on the swap.
    deadline = time.monotonic() + _cap(ctx, _COUNT_SETTLE_WAIT_S)
    while True:
        counts = tuple(
            nfw.describe_firewall_policy(FirewallPolicyArn=p)["FirewallPolicyResponse"].get(
                "NumberOfAssociations")
            for p in (first, second)
        )
        if counts == (0, 1) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert counts == (0, 1), (
        f"NumberOfAssociations of the (first, second) policy read {counts!r}, expected (0, 1)"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
