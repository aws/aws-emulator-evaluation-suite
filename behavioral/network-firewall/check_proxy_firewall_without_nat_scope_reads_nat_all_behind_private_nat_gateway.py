"""proxy-firewall-without-nat-scope-reads-nat-all-behind-private-nat-gateway."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proxy-firewall-without-nat-scope-reads-nat-all-behind-private-nat-gateway"
GROUP = "proxy-firewall"
SERVICES = ["network-firewall"]

_READY_WAIT_S = 1200
_FIREWALL_GONE_WAIT_S = 900
_NAT_GONE_WAIT_S = 600
_ENI_DRAIN_WAIT_S = 420
_POLICY_FREE_WAIT_S = 420
_PRIMARY_IP = "10.73.2.20"
_SECOND_IP = "10.73.2.21"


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


def _a_zone(ec2) -> str:
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert names, "the region lists no available Availability Zone"
    return names[0]


def _clear_subnet(ec2, subnet_id: str, budget_s: float) -> None:
    # Endpoint and NAT gateway interfaces are released after their owners report deleted.
    deadline = time.monotonic() + budget_s
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"interfaces remained in a subnet {budget_s}s into teardown")
        time.sleep(2)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _live_nat_gateways(ec2, vpc_id: str) -> list[dict]:
    found = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        found += [g for g in page["NatGateways"] if g["State"] != "deleted"]
    return found


def _nat_gateways_deleted(ec2, vpc_id: str, budget_s: float) -> None:
    """Wait until every NAT gateway in the VPC reads deleted, deleting any still available."""
    deadline = time.monotonic() + budget_s
    asked: set[str] = set()
    while live := _live_nat_gateways(ec2, vpc_id):
        for gw in live:
            if gw["State"] in ("available", "failed") and gw["NatGatewayId"] not in asked:
                ec2.delete_nat_gateway(NatGatewayId=gw["NatGatewayId"])
                asked.add(gw["NatGatewayId"])
        if time.monotonic() > deadline:
            states = sorted(g["State"] for g in live)
            raise AssertionError(f"NAT gateways in states {states!r} after {budget_s}s")
        time.sleep(2)


def _absent(nfw, arn: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nfw.describe_firewall(FirewallArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the proxy firewall was still described {budget_s}s after delete")
        time.sleep(2)


def _delete_proxy_firewall(ctx, nfw, arn: str) -> None:
    try:
        fw = nfw.describe_firewall(FirewallArn=arn)["Firewall"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    # A proxy firewall is deleted only once it has left PROVISIONING.
    deadline = time.monotonic() + _cap(ctx, _READY_WAIT_S)
    while nfw.describe_firewall(FirewallArn=arn)["FirewallStatus"]["Status"] == "PROVISIONING":
        if time.monotonic() > deadline:
            raise AssertionError("the proxy firewall never left PROVISIONING during teardown")
        time.sleep(2)
    if fw["DeleteProtection"]:
        nfw.update_firewall_delete_protection(FirewallArn=arn, DeleteProtection=False)
    try:
        nfw.delete_firewall(FirewallArn=arn, DeleteAssociatedNatGateways=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _absent(nfw, arn, _cap(ctx, _FIREWALL_GONE_WAIT_S))


def _until_ready(nfw, arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = nfw.describe_firewall(FirewallArn=arn)
        status = got["FirewallStatus"]["Status"]
        if status == "READY":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy firewall status {status!r} after {budget_s}s")
        time.sleep(2)


def _own_arn(ctx, kind: str, name: str) -> str:
    """The pattern of this account's Network Firewall ``kind`` ARN for ``name`` in this Region."""
    return (rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
            rf"{kind}/{re.escape(name)}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A proxy mode firewall created without TransparentFilteringNatScope uses NAT_ALL, behind
    a private NAT gateway it made in the mapped subnet with the first listed address as primary.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateFirewall.html
    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_NatGatewayCreateMapping.html
    Reference: https://aws.amazon.com/blogs/networking-and-content-delivery/aws-network-firewall-proxy-and-native-nat-gateway-integration/
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfw-proxy-")
    mark = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.73.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": mark + [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), "CreateVpc answered an id not of the vpc- form"

    zone = _a_zone(ec2)
    endpoint_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.1.0/26", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=endpoint_subnet: _clear_subnet(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    nat_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.2.0/26", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=nat_subnet: _clear_subnet(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    for sid in (endpoint_subnet, nat_subnet):
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), "CreateSubnet answered an id not of the subnet- form"
    assert endpoint_subnet != nat_subnet, "the two subnets were given the same id"

    policy_arn = nfw.create_firewall_policy(
        FirewallPolicyName=name,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        },
        Tags=mark,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _free_policy_then_delete(nfw, p, _cap(ctx, _POLICY_FREE_WAIT_S)))
    assert re.fullmatch(_own_arn(ctx, "firewall-policy", name), policy_arn), (
        "CreateFirewallPolicy answered an ARN that is not this account's firewall-policy/<name>"
    )
    # Runs after the firewall's own delete: the NAT gateway it made must read deleted first.
    ctx.on_cleanup(lambda v=vpc_id: _nat_gateways_deleted(ec2, v, _cap(ctx, _NAT_GONE_WAIT_S)))

    before = _live_nat_gateways(ec2, vpc_id)
    assert before == [], f"the new VPC already holds {len(before)} NAT gateway(s) before CreateFirewall"

    made = nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy_arn,
        VpcEndpoint={"VpcId": vpc_id, "SubnetMappings": [{"SubnetId": endpoint_subnet}]},
        NatGatewayCreateMappings=[{"SubnetId": nat_subnet, "PrivateIps": [_PRIMARY_IP, _SECOND_IP]}],
        Tags=mark,
    )
    firewall_arn = made["Firewall"]["FirewallArn"]
    ctx.on_cleanup(lambda a=firewall_arn: _delete_proxy_firewall(ctx, nfw, a))
    assert re.fullmatch(_own_arn(ctx, "firewall", name), firewall_arn), (
        "CreateFirewall answered an ARN that is not this account's firewall/<name>"
    )

    ready = _until_ready(nfw, firewall_arn, _cap(ctx, _READY_WAIT_S))
    scope = ready["Firewall"].get("TransparentFilteringNatScope")
    assert scope == "NAT_ALL", (
        f"a proxy firewall created without TransparentFilteringNatScope reads {scope!r}, "
        f"expected NAT_ALL"
    )

    sync = ready["FirewallStatus"]["SyncStates"]
    assert set(sync) == {zone}, f"sync states cover zones {sorted(sync)!r}, expected [{zone!r}]"
    attachments = sync[zone].get("NatGatewayAttachments", [])
    assert len(attachments) == 1, (
        f"the zone lists {len(attachments)} NAT gateway attachment(s), expected one"
    )
    nat_id = attachments[0]["NatGatewayId"]
    assert re.fullmatch(r"nat-[0-9a-f]+", nat_id), "the NAT gateway attachment carries no nat- id"

    gateway = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"][0]
    assert gateway["VpcId"] == vpc_id and gateway["SubnetId"] == nat_subnet, (
        "the NAT gateway the firewall reports is not in the mapped subnet of its VPC"
    )
    assert gateway["ConnectivityType"] == "private", (
        f"a mapping with no allocation ids made a {gateway['ConnectivityType']!r} NAT gateway"
    )
    addresses = {a["PrivateIp"]: a.get("IsPrimary") for a in gateway["NatGatewayAddresses"]}
    assert addresses.get(_PRIMARY_IP) is True, (
        f"the first listed address is not primary; addresses and primacy read {addresses!r}"
    )
    assert set(addresses) == {_PRIMARY_IP, _SECOND_IP}, (
        f"the NAT gateway holds {sorted(addresses)!r}, expected the two mapped addresses"
    )
    assert addresses.get(_SECOND_IP) is False, (
        f"the second listed address is not secondary; addresses and primacy read {addresses!r}"
    )
    primaries = [ip for ip, flag in addresses.items() if flag]
    assert primaries == [_PRIMARY_IP], f"primary addresses read {primaries!r}, expected exactly one"
    in_vpc = [g["NatGatewayId"] for g in _live_nat_gateways(ec2, vpc_id)]
    assert in_vpc == [nat_id], f"the VPC holds {len(in_vpc)} live NAT gateway(s), expected the firewall's one"

    nfw.delete_firewall(FirewallArn=firewall_arn, DeleteAssociatedNatGateways=True)
    _absent(nfw, firewall_arn, _cap(ctx, _FIREWALL_GONE_WAIT_S))
    deadline = time.monotonic() + _cap(ctx, _NAT_GONE_WAIT_S)
    while (state := ec2.describe_nat_gateways(
            NatGatewayIds=[nat_id])["NatGateways"][0]["State"]) != "deleted":
        if time.monotonic() > deadline:
            raise AssertionError(f"the firewall's NAT gateway is {state!r} after the firewall went")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
