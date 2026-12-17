"""vpc-attachment-follows-ec2-into-and-out-of-global-network."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-attachment-follows-ec2-into-and-out-of-global-network"
GROUP = "transit-gateway-registration"
SERVICES = ["ec2", "networkmanager"]

_MARK = {"Key": "sim2real", "Value": CHECK}
_VPC_CIDR = "10.42.0.0/16"
_SUBNET_CIDR = "10.42.8.0/24"
_PROVISION_S = 600.0
_DISCOVERY_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(20.0, min(want_s, left - 60.0))


def _until(read, ok, what: str, budget_s: float):
    """Read until ``ok(value)`` holds; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _state(describe, key: str, gone: str) -> str:
    """The EC2 ``State`` of one resource, or ``deleted`` once EC2 no longer knows it."""
    try:
        items = describe()[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == gone:
            return "deleted"
        raise
    return items[0]["State"] if items else "deleted"


def _resources(nm, gn_id: str, gateway_arn: str, kind: str) -> dict:
    """ARN -> resource of type ``kind`` the global network holds under ``gateway_arn``."""
    out, token = {}, None
    while True:
        kw = {"GlobalNetworkId": gn_id, "RegisteredGatewayArn": gateway_arn, "ResourceType": kind}
        if token:
            kw["NextToken"] = token
        page = nm.get_network_resources(**kw)
        out.update({r["ResourceArn"]: r for r in page.get("NetworkResources", [])})
        token = page.get("NextToken")
        if not token:
            return out


def _registrations(nm, gn_id: str, arn: str) -> list:
    codes, token = [], None
    while True:
        kw = {"GlobalNetworkId": gn_id, "TransitGatewayArns": [arn]}
        if token:
            kw["NextToken"] = token
        page = nm.get_transit_gateway_registrations(**kw)
        codes += [r["State"]["Code"] for r in page.get("TransitGatewayRegistrations", [])
                  if r["TransitGatewayArn"] == arn]
        token = page.get("NextToken")
        if not token:
            return codes


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC attachment made on a gateway after it is registered joins the global network's
    resources, and once EC2 deletes it the global network drops it while keeping the gateway.

    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/tgw-registrations.html
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-xsvc-gn-"), Tags=[_MARK],
    )["GlobalNetwork"]["GlobalNetworkId"]

    def drop_network(g=gn_id) -> None:
        _teardown(lambda: nm.delete_global_network(GlobalNetworkId=g),
                  "ResourceNotFoundException")()
        _until(lambda: nm.describe_global_networks(GlobalNetworkIds=[g])["GlobalNetworks"],
               lambda found: found == [], f"global network {g} deleted", _cap(ctx, 300.0))

    ctx.on_cleanup(drop_network)
    assert re.fullmatch(r"global-network-[0-9a-f]{17}", gn_id), f"GlobalNetworkId {gn_id!r}"

    tgw = ec2.create_transit_gateway(
        Description=ctx.unique_name("sim2real-xsvc-tgw-"),
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": [_MARK]}],
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]

    def tgw_state(t=tgw_id) -> str:
        return _state(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[t]),
                      "TransitGateways", "InvalidTransitGatewayID.NotFound")

    def drop_tgw(t=tgw_id) -> None:
        _until(tgw_state, lambda s: s != "pending", f"gateway {t} settled", _cap(ctx, _PROVISION_S))
        _teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=t),
                  "InvalidTransitGatewayID.NotFound")()
        _until(tgw_state, lambda s: s == "deleted", f"gateway {t} deleted", _cap(ctx, _PROVISION_S))

    ctx.on_cleanup(drop_tgw)
    arn = re.fullmatch(rf"(arn:[a-z-]+:ec2:{re.escape(ctx.region)}:{ctx.account}:)"
                       rf"transit-gateway/{tgw_id}", tgw_arn)
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id) and arn, (
        f"gateway id {tgw_id!r} or its ARN is not of this account and Region")

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": [_MARK]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VpcId {vpc_id!r}"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region lists no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_MARK]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{17}", subnet_id), f"SubnetId {subnet_id!r}"

    _until(tgw_state, lambda s: s == "available", f"gateway {tgw_id} available",
           _cap(ctx, _PROVISION_S))
    nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)

    def deregister() -> None:
        if not _registrations(nm, gn_id, tgw_arn):
            return
        _teardown(lambda: nm.deregister_transit_gateway(
            GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn), "ResourceNotFoundException")()
        _until(lambda: _registrations(nm, gn_id, tgw_arn), lambda c: c == [],
               "registration removed", _cap(ctx, 300.0))

    ctx.on_cleanup(deregister)
    _until(lambda: _registrations(nm, gn_id, tgw_arn), lambda c: c == ["AVAILABLE"],
           "registration AVAILABLE", _cap(ctx, 300.0))

    att_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": [_MARK]}],
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def att_state(a=att_id) -> str:
        return _state(lambda: ec2.describe_transit_gateway_vpc_attachments(
            TransitGatewayAttachmentIds=[a]), "TransitGatewayVpcAttachments",
            "InvalidTransitGatewayAttachmentID.NotFound")

    def drop_attachment(a=att_id) -> None:
        settled = _until(att_state, lambda s: s not in ("initiating", "pending", "modifying"),
                         f"attachment {a} settled", _cap(ctx, _PROVISION_S))
        if settled not in ("deleting", "deleted"):
            _teardown(lambda: ec2.delete_transit_gateway_vpc_attachment(
                TransitGatewayAttachmentId=a), "InvalidTransitGatewayAttachmentID.NotFound")()
        _until(att_state, lambda s: s == "deleted", f"attachment {a} deleted",
               _cap(ctx, _PROVISION_S))

    ctx.on_cleanup(drop_attachment)
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", att_id), f"attachment id {att_id!r}"
    att_arn = f"{arn.group(1)}transit-gateway-attachment/{att_id}"
    _until(att_state, lambda s: s == "available", f"attachment {att_id} available",
           _cap(ctx, _PROVISION_S))

    joined = _until(lambda: _resources(nm, gn_id, tgw_arn, "transit-gateway-attachment"),
                    lambda r: att_arn in r, "attachment in the global network",
                    _cap(ctx, _DISCOVERY_S))
    entry = joined[att_arn]
    seen = (entry.get("ResourceId"), entry.get("AccountId"), entry.get("AwsRegion"))
    assert seen == (att_id, ctx.account, ctx.region), (
        f"attachment resource (id matches, account matches, region) is "
        f"{(seen[0] == att_id, seen[1] == ctx.account, seen[2])!r}")

    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=att_id)
    _until(att_state, lambda s: s == "deleted", f"attachment {att_id} deleted in EC2",
           _cap(ctx, _PROVISION_S))
    _until(lambda: _resources(nm, gn_id, tgw_arn, "transit-gateway-attachment"),
           lambda r: att_arn not in r, "deleted attachment dropped from the global network",
           _cap(ctx, _DISCOVERY_S))
    gateways = _resources(nm, gn_id, tgw_arn, "transit-gateway")
    assert tgw_arn in gateways, (
        f"the registered gateway left the global network with its attachment: {len(gateways)} listed")
    assert _registrations(nm, gn_id, tgw_arn) == ["AVAILABLE"], "registration left AVAILABLE"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
