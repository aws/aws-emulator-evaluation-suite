"""associate-subnets-nat-mappings-on-standard-firewall-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-subnets-nat-mappings-on-standard-firewall-rejected"
GROUP = "validation"
SERVICES = ["network-firewall"]

_READY_BUDGET_S = 1200
_GONE_BUDGET_S = 900


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _drop_policy(nfw, arn):
    """Delete the policy, retrying while a just-deleted firewall still holds its reference."""

    def call():
        pause = 2.0
        for _ in range(10):
            try:
                nfw.delete_firewall_policy(FirewallPolicyArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidOperationException":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError("the firewall policy was still in use after 10 delete attempts")

    return call


def _ec2_delete(fn):
    """Delete a subnet or VPC, waiting out the endpoint interfaces a deleted firewall releases."""

    def call():
        pause = 2.0
        for _ in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in ("InvalidSubnetID.NotFound", "InvalidVpcID.NotFound"):
                    return
                if code != "DependencyViolation":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 40.0)
        raise AssertionError("the delete still hit DependencyViolation after 10 attempts")

    return call


def _remove_firewall(nfw, name, own_subnet):
    """Drop any subnet beyond the firewall's own, delete it, and wait until it is gone."""

    def call():
        try:
            seen = nfw.describe_firewall(FirewallName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        extra = [m["SubnetId"] for m in seen["Firewall"]["SubnetMappings"]
                 if m["SubnetId"] != own_subnet]
        if extra:
            nfw.disassociate_subnets(FirewallName=name, SubnetIds=extra,
                                     UpdateToken=seen["UpdateToken"])
            _ready(nfw, name, None, [own_subnet])
        nfw.delete_firewall(FirewallName=name)
        deadline = time.monotonic() + _GONE_BUDGET_S
        pause = 2.0
        while True:
            try:
                nfw.describe_firewall(FirewallName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"firewall still present {_GONE_BUDGET_S}s after DeleteFirewall")
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)

    return call


def _ready(nfw, name, left, subnets, zones=()):
    """Poll until the firewall is READY and IN_SYNC with exactly ``subnets`` mapped and an
    attachment READY in each of ``zones``."""
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(60.0, min(_READY_BUDGET_S, left - 300))
    pause = 2.0
    while True:
        seen = nfw.describe_firewall(FirewallName=name)
        status = seen["FirewallStatus"]
        mapped = sorted(m["SubnetId"] for m in seen["Firewall"]["SubnetMappings"])
        attached = status.get("SyncStates", {})
        if (status["Status"] == "READY" and status["ConfigurationSyncStateSummary"] == "IN_SYNC"
                and mapped == sorted(subnets)
                and all(attached.get(z, {}).get("Attachment", {}).get("Status") == "READY"
                        for z in zones)):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"firewall did not reach READY and IN_SYNC with {len(subnets)} subnet(s): "
                f"status {status.get('Status')!r}, {len(mapped)} subnet(s) mapped"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateSubnets refuses NatGatewayCreateMappings on a standard firewall, and the refusal
    adds no subnet, creates no NAT gateway and leaves the update token usable.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_AssociateSubnets.html
    """
    nfw = ctx.client("network-firewall")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asnat-")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    ec2_labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_delete(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc answered VPC id {vpc_id!r}"
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the Region offers {len(zones)} available zone(s); two are needed"
    layout = (("10.74.1.0/24", zones[0]), ("10.74.2.0/24", zones[1]), ("10.74.3.0/24", zones[1]))
    subnet_ids = []
    for cidr, zone in layout:
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_labels}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_ec2_delete(lambda s=sid: ec2.delete_subnet(SubnetId=s)))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"CreateSubnet answered subnet id {sid!r}"
        subnet_ids.append(sid)
    home, second, nat_subnet = subnet_ids

    policy = nfw.create_firewall_policy(
        FirewallPolicyName=f"{name}-policy",
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:pass"],
            "StatelessFragmentDefaultActions": ["aws:pass"],
        },
        Tags=labels,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(_drop_policy(nfw, policy))
    assert re.fullmatch(rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"firewall-policy/{re.escape(name)}-policy", policy), (
        f"policy ARN {policy!r} does not name this Region, account and policy"
    )

    ctx.on_cleanup(_remove_firewall(nfw, name, home))
    made = nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy, VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": home}], DeleteProtection=False,
        SubnetChangeProtection=False, Tags=labels,
    )
    arn = made["Firewall"]["FirewallArn"]
    assert re.fullmatch(rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"firewall/{re.escape(name)}", arn), (
        f"firewall ARN {arn!r} does not name this Region, account and firewall"
    )
    assert made["Firewall"].get("NatGatewayCreateMappings") in (None, []), (
        f"a standard firewall came back with NAT mappings: {made['Firewall']['NatGatewayCreateMappings']!r}"
    )

    before = _ready(nfw, name, ctx.time_left(), [home])
    token = before["UpdateToken"]

    got = _refused(lambda: nfw.associate_subnets(
        FirewallArn=arn, UpdateToken=token, SubnetMappings=[{"SubnetId": second}],
        NatGatewayCreateMappings=[{"SubnetId": nat_subnet, "PrivateIps": ["10.74.3.10"]}],
    ))
    want = (
        "InvalidRequestException",
        "NatGatewayMappings can only be specified when NoSourcePreservation is true.",
    )
    assert got == want, f"AssociateSubnets with NAT mappings answered {got!r}, expected {want!r}"

    after = nfw.describe_firewall(FirewallArn=arn)
    mapped = [m["SubnetId"] for m in after["Firewall"]["SubnetMappings"]]
    assert mapped == [home], f"the refused call changed the subnet mappings to {len(mapped)} entries"
    zones_synced = sorted(after["FirewallStatus"].get("SyncStates", {}))
    assert zones_synced == [zones[0]], f"firewall endpoints are in zones {zones_synced!r}"
    assert after["UpdateToken"] == token, "the refused call replaced the firewall's update token"
    nats = ec2.describe_nat_gateways(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NatGateways"]
    assert nats == [], f"the refused call created {len(nats)} NAT gateway(s) in the VPC"

    # The control: the same token still drives a change, so only the NAT mappings were refused.
    wording = f"{name} standard mode"
    changed = nfw.update_firewall_description(FirewallArn=arn, UpdateToken=token,
                                              Description=wording)
    assert changed["UpdateToken"] != token, "UpdateFirewallDescription kept the old update token"
    deadline = time.monotonic() + 120
    while True:
        shown = nfw.describe_firewall(FirewallArn=arn)["Firewall"].get("Description")
        if shown == wording:
            break
        assert time.monotonic() < deadline, f"Description reads {shown!r}, expected {wording!r}"
        time.sleep(2)

    # The legal neighbour: the same subnet without NAT mappings is accepted and mapped.
    fresh = _ready(nfw, name, ctx.time_left(), [home])
    joined = nfw.associate_subnets(
        FirewallArn=arn, UpdateToken=fresh["UpdateToken"], SubnetMappings=[{"SubnetId": second}],
    )
    echoed = sorted(m["SubnetId"] for m in joined["SubnetMappings"])
    assert echoed == sorted([home, second]), (
        f"AssociateSubnets answered {len(echoed)} subnet mapping(s), expected the two subnets"
    )
    settled = _ready(nfw, name, ctx.time_left(), [home, second], zones[:2])
    synced_now = sorted(settled["FirewallStatus"].get("SyncStates", {}))
    assert synced_now == zones[:2], f"firewall endpoints are in zones {synced_now!r}, expected {zones[:2]!r}"
    nats = ec2.describe_nat_gateways(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NatGateways"]
    assert nats == [], f"associating a standard firewall's subnet created {len(nats)} NAT gateway(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
