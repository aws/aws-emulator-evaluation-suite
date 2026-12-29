"""proxy-firewall-nat-mapping-outside-endpoint-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proxy-firewall-nat-mapping-outside-endpoint-zone-rejected"
GROUP = "proxy-firewall"
SERVICES = ["network-firewall"]

_READY_WAIT_S = 1200
_FIREWALL_GONE_WAIT_S = 900
_NAT_GONE_WAIT_S = 600
_ENI_DRAIN_WAIT_S = 420
_POLICY_FREE_WAIT_S = 420
_NAT_IP = "10.74.2.30"
_SAME_ZONE_NAT_IP = "10.74.3.30"
_REFUSAL = "VpcEndpoint subnet must be in the same availability zone as the NAT gateway."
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


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` meets; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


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


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the check needs two available zones; the region lists {zones!r}"
    return zones[:2]


def _empty_then_delete(ec2, subnet_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"a subnet kept interfaces for {budget_s}s of teardown")
        time.sleep(2)
    try:
        ec2.delete_subnet(SubnetId=subnet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _nat_gateways_in(ec2, vpc_id: str) -> list[dict]:
    out = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        out += [g for g in page["NatGateways"] if g["State"] != "deleted"]
    return out


def _no_nat_gateway_left(ec2, vpc_id: str, budget_s: float) -> None:
    """Delete and wait out any NAT gateway in the VPC, should the refused create have made one."""
    deadline = time.monotonic() + budget_s
    sent: set[str] = set()
    while left := _nat_gateways_in(ec2, vpc_id):
        for gw in left:
            if gw["State"] in ("available", "failed") and gw["NatGatewayId"] not in sent:
                ec2.delete_nat_gateway(NatGatewayId=gw["NatGatewayId"])
                sent.add(gw["NatGatewayId"])
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} NAT gateway(s) not deleted after {budget_s}s")
        time.sleep(2)


def _status(nfw, name: str) -> str | None:
    """The firewall's status, or None once DescribeFirewall reports it not found."""
    try:
        return nfw.describe_firewall(FirewallName=name)["FirewallStatus"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _no_firewall_named(ctx, nfw, name: str) -> None:
    """Delete the firewall ``name`` with its NAT gateway once it has left PROVISIONING, and wait it out."""
    deadline = time.monotonic() + _cap(ctx, _READY_WAIT_S)
    while (status := _status(nfw, name)) == "PROVISIONING":
        if time.monotonic() > deadline:
            raise AssertionError("the proxy firewall never left PROVISIONING during teardown")
        time.sleep(2)
    if status is None:
        return
    try:
        nfw.delete_firewall(FirewallName=name, DeleteAssociatedNatGateways=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _cap(ctx, _FIREWALL_GONE_WAIT_S)
    while True:
        try:
            nfw.describe_firewall(FirewallName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("an accepted proxy firewall did not finish deleting")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFirewall refuses a proxy firewall whose NAT gateway mapping names a zone its endpoint
    subnets do not, and leaves no firewall or NAT gateway behind; the same request with the NAT
    subnet in the endpoint's zone is accepted and makes the NAT gateway in that subnet.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_CreateFirewall.html
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-nfw-natzone-")
    tagset = [{"Key": "sim2real", "Value": CHECK}]
    endpoint_zone, other_zone = _two_zones(ec2)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset + [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), "CreateVpc answered an id not of the vpc- form"
    endpoint_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.1.0/26", AvailabilityZone=endpoint_zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=endpoint_subnet: _empty_then_delete(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    nat_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.2.0/26", AvailabilityZone=other_zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=nat_subnet: _empty_then_delete(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    same_zone_subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.3.0/26", AvailabilityZone=endpoint_zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=same_zone_subnet: _empty_then_delete(ec2, s, _cap(ctx, _ENI_DRAIN_WAIT_S)))
    subnets = (endpoint_subnet, nat_subnet, same_zone_subnet)
    for made in subnets:
        assert re.fullmatch(r"subnet-[0-9a-f]+", made), "CreateSubnet answered an id not of the subnet- form"
    assert len(set(subnets)) == 3, "the three subnets were not given three ids"

    policy_arn = nfw.create_firewall_policy(
        FirewallPolicyName=name,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
        },
        Tags=tagset,
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _free_policy_then_delete(nfw, p, _cap(ctx, _POLICY_FREE_WAIT_S)))
    expected_arn = (rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                    rf"firewall-policy/{re.escape(name)}")
    assert re.fullmatch(expected_arn, policy_arn), (
        "CreateFirewallPolicy answered an ARN that is not this account's firewall-policy/<name>"
    )

    # The NAT values are legal on their own: EC2 would make this private NAT gateway.
    dry = _refused(lambda: ec2.create_nat_gateway(
        SubnetId=nat_subnet, ConnectivityType="private", PrivateIpAddress=_NAT_IP, DryRun=True))
    assert dry[0] == "DryRunOperation", f"a dry-run private NAT gateway in the mapped subnet gave {dry!r}"

    # Registered before the create, so an accepted request still leaves nothing behind.
    ctx.on_cleanup(lambda v=vpc_id: _no_nat_gateway_left(ec2, v, _cap(ctx, _NAT_GONE_WAIT_S)))
    ctx.on_cleanup(lambda n=name: _no_firewall_named(ctx, nfw, n))

    before = _nat_gateways_in(ec2, vpc_id)
    assert before == [], f"the new VPC already holds {len(before)} NAT gateway(s) before CreateFirewall"

    got = _refused(lambda: nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy_arn,
        VpcEndpoint={"VpcId": vpc_id, "SubnetMappings": [{"SubnetId": endpoint_subnet}]},
        NatGatewayCreateMappings=[{"SubnetId": nat_subnet, "PrivateIps": [_NAT_IP]}],
        Tags=tagset,
    ))
    assert got == ("InvalidRequestException", _REFUSAL), (
        f"a NAT mapping in a zone with no endpoint subnet was refused with {got!r}"
    )

    absent = _refused(lambda: nfw.describe_firewall(FirewallName=name))
    assert absent == ("ResourceNotFoundException", _NOT_FOUND), (
        f"DescribeFirewall after the refused create answered {absent!r}"
    )
    gateways = _nat_gateways_in(ec2, vpc_id)
    assert gateways == [], f"the refused create left {len(gateways)} NAT gateway(s) in the VPC"

    # Positive control: the same request with only the NAT subnet moved into the endpoint's zone
    # (its address at the same offset of that subnet) is accepted.
    made = nfw.create_firewall(
        FirewallName=name, FirewallPolicyArn=policy_arn,
        VpcEndpoint={"VpcId": vpc_id, "SubnetMappings": [{"SubnetId": endpoint_subnet}]},
        NatGatewayCreateMappings=[{"SubnetId": same_zone_subnet, "PrivateIps": [_SAME_ZONE_NAT_IP]}],
        Tags=tagset,
    )["Firewall"]
    expected_fw = (rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                   rf"firewall/{re.escape(name)}")
    assert re.fullmatch(expected_fw, made["FirewallArn"]), (
        "CreateFirewall answered an ARN that is not this account's firewall/<name>"
    )

    deadline = time.monotonic() + _cap(ctx, _READY_WAIT_S)
    while (status := _status(nfw, name)) != "READY":
        assert status is not None, "the accepted proxy firewall stopped being described before READY"
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted proxy firewall is {status!r} after {_READY_WAIT_S}s")
        time.sleep(2)
    ready = nfw.describe_firewall(FirewallName=name)
    assert ready["Firewall"]["FirewallArn"] == made["FirewallArn"], (
        "DescribeFirewall by name read a different firewall ARN than CreateFirewall answered"
    )
    sync = ready["FirewallStatus"]["SyncStates"]
    assert set(sync) == {endpoint_zone}, (
        f"sync states cover zones {sorted(sync)!r}, expected only the endpoint's zone"
    )
    attachments = sync[endpoint_zone].get("NatGatewayAttachments", [])
    assert len(attachments) == 1, f"the endpoint's zone lists {len(attachments)} NAT gateway attachment(s)"
    nat_id = attachments[0]["NatGatewayId"]
    assert re.fullmatch(r"nat-[0-9a-f]+", nat_id), "the NAT gateway attachment carries no nat- id"
    gateway = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"][0]
    assert (gateway["VpcId"], gateway["SubnetId"]) == (vpc_id, same_zone_subnet), (
        "the accepted firewall's NAT gateway is not in the mapped subnet of its VPC"
    )
    addresses = sorted(a["PrivateIp"] for a in gateway["NatGatewayAddresses"])
    assert addresses == [_SAME_ZONE_NAT_IP], f"the NAT gateway holds {addresses!r}, expected the mapped address"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
