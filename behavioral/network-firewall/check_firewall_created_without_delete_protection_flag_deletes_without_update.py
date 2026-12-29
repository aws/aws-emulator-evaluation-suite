"""firewall-created-without-delete-protection-flag-deletes-without-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "firewall-created-without-delete-protection-flag-deletes-without-update"
GROUP = "firewall-defaults"
SERVICES = ["network-firewall"]

_FIREWALL_GONE_WAIT_S = 900
_ENI_DRAIN_WAIT_S = 420
_LIST_SETTLE_WAIT_S = 180
_POLICY_FREE_WAIT_S = 420
_NOT_FOUND = "No object with the provided name or resource identifier was found"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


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


def _arn_of(ctx, kind: str, name: str) -> str:
    """The pattern a Network Firewall ARN of ``kind``/``name`` in this account and Region matches."""
    return (rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{kind}/{re.escape(name)}")


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the region reported no available Availability Zone"
    return zones[0]


def _eni_free_then_delete_subnet(ec2, subnet_id: str, budget_s: float) -> None:
    # Firewall endpoint interfaces can outlive the firewall briefly; the subnet waits for them.
    deadline = time.monotonic() + budget_s
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
        )["NetworkInterfaces"]
        if not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} interface(s) still in the subnet after {budget_s}s")
        time.sleep(2)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _gone(nfw, arn: str, budget_s: float) -> tuple[str, str]:
    """Poll DescribeFirewall until it is refused as not found; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nfw.describe_firewall(FirewallArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"firewall still described after {budget_s}s of deletion")
        time.sleep(2)


def _remove_firewall(ctx, nfw, arn: str) -> None:
    try:
        current = nfw.describe_firewall(FirewallArn=arn)["Firewall"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if current["DeleteProtection"]:
        nfw.update_firewall_delete_protection(FirewallArn=arn, DeleteProtection=False)
    try:
        nfw.delete_firewall(FirewallArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(nfw, arn, _cap(ctx, _FIREWALL_GONE_WAIT_S))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A firewall created with DeleteProtection left out reads it as False and DeleteFirewall
    removes it with no protection update first; the dead firewall then refuses a description update.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateFirewall.html
    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_DeleteFirewall.html
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfw-dpdef-")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label + [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), "CreateVpc answered an id not of the vpc- form"

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.4.0/26", AvailabilityZone=_first_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _eni_free_then_delete_subnet(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), "CreateSubnet answered an id not of the subnet- form"

    policy_arn = nfw.create_firewall_policy(
        FirewallPolicyName=name,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        },
        Tags=label,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _free_policy_then_delete(nfw, p, _cap(ctx, _POLICY_FREE_WAIT_S)))
    assert re.fullmatch(_arn_of(ctx, "firewall-policy", name), policy_arn), (
        "CreateFirewallPolicy answered an ARN that is not this account's firewall-policy/<name>"
    )

    made = nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy_arn, VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": subnet_id}], Tags=label,
    )
    firewall_arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda a=firewall_arn: _remove_firewall(ctx, nfw, a))
    assert re.fullmatch(_arn_of(ctx, "firewall", name), firewall_arn), (
        "CreateFirewall answered an ARN that is not this account's firewall/<name>"
    )

    assert made["Firewall"]["DeleteProtection"] is False, (
        f"CreateFirewall without DeleteProtection answered DeleteProtection="
        f"{made['Firewall']['DeleteProtection']!r}, expected False"
    )
    described = nfw.describe_firewall(FirewallArn=firewall_arn)["Firewall"]
    assert described["FirewallName"] == name, (
        f"DescribeFirewall named {described['FirewallName']!r}, expected {name!r}"
    )
    assert described["FirewallArn"] == firewall_arn, "DescribeFirewall answered another firewall's ARN"
    # Read immediately before the delete; no UpdateFirewallDeleteProtection is sent in between.
    assert described["DeleteProtection"] is False, (
        f"DescribeFirewall read DeleteProtection={described['DeleteProtection']!r} for a firewall "
        f"created without it, expected False"
    )
    deleting = nfw.delete_firewall(FirewallArn=firewall_arn)
    assert deleting["Firewall"]["FirewallName"] == name, (
        f"DeleteFirewall answered for {deleting['Firewall']['FirewallName']!r}, expected {name!r}"
    )

    gone = _gone(nfw, firewall_arn, _cap(ctx, _FIREWALL_GONE_WAIT_S))
    assert gone == ("ResourceNotFoundException", _NOT_FOUND), (
        f"DescribeFirewall of the deleted firewall was refused with {gone!r}"
    )

    # The listing may trail the describe; read it until the deleted name drops out.
    deadline = time.monotonic() + _cap(ctx, _LIST_SETTLE_WAIT_S)
    while True:
        names = set()
        for page in nfw.get_paginator("list_firewalls").paginate(VpcIds=[vpc_id]):
            names |= {f["FirewallName"] for f in page["Firewalls"]}
        if name not in names or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert name not in names, f"ListFirewalls for the VPC still names the deleted firewall: {names!r}"

    dead = _refusal(lambda: nfw.update_firewall_description(
        FirewallArn=firewall_arn, Description="after deletion"))
    assert dead == ("ResourceNotFoundException", _NOT_FOUND), (
        f"UpdateFirewallDescription on the deleted firewall was refused with {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
