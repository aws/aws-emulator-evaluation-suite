"""s3-gateway-endpoint-delete-rejected-while-interface-endpoint-is-inbound-resolver-only."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-gateway-endpoint-delete-rejected-while-interface-endpoint-is-inbound-resolver-only"
GROUP = "inbound-only-private-dns"
SERVICES = ["ec2"]

_CIDR = "10.86.0.0/16"
_SUBNET = "10.86.4.0/24"
_TAG = "s3-gw-inbound-only"
_ID = r"[0-9a-f]{8}(?:[0-9a-f]{9})?"


def _budget_s(ctx, cap_s, margin_s=90.0):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - margin_s))


def _until(probe, done, budget_s, what):
    """Read until ``done`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _shaped(kind, rid):
    """Fail unless ``rid`` is an EC2 id of the form ``<kind>-`` and 8 or 17 hex digits."""
    assert isinstance(rid, str) and re.fullmatch(f"{kind}-{_ID}", rid), f"{kind} id has shape {rid!r}"


def _tagged(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": _TAG}]}]


def _one(ec2, vpce_id):
    found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    assert len(found) == 1, f"DescribeVpcEndpoints for one id returned {len(found)} endpoints"
    return found[0]


def _state(ec2, vpce_id):
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "absent"
        raise
    return found[0]["State"].lower() if found else "absent"


def _remove_endpoint(ec2, vpce_id, budget_s=240.0):
    """Delete one endpoint unless it is already gone, then wait until it no longer describes live."""
    if _state(ec2, vpce_id) in ("absent", "deleted"):
        return
    out = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    if out.get("Unsuccessful"):
        raise AssertionError(f"teardown of {vpce_id} refused: {out['Unsuccessful']!r}")
    _until(lambda: _state(ec2, vpce_id), lambda s: s in ("absent", "deleted"), budget_s,
           f"endpoint {vpce_id} deleted")


def _remove_network(ec2, vpc_id, parts, budget_s=180.0):
    """Delete the subnet, security group and VPC, backing off while endpoint interfaces detach."""
    deadline = time.monotonic() + budget_s
    pending = list(parts) + [("vpc", vpc_id)]
    gone = {"subnet": "InvalidSubnetID.NotFound", "sg": "InvalidGroup.NotFound", "vpc": "InvalidVpcID.NotFound"}
    delay = 2.0
    for _ in range(10):
        held = []
        for kind, rid in pending:
            try:
                if kind == "subnet":
                    ec2.delete_subnet(SubnetId=rid)
                elif kind == "sg":
                    ec2.delete_security_group(GroupId=rid)
                else:
                    ec2.delete_vpc(VpcId=rid)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone[kind]:
                    continue
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
                held.append((kind, rid))
        pending = held
        if not pending:
            return
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"network pieces still held after the retries: {pending!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpcEndpoints refuses an S3 gateway endpoint while an interface endpoint in its VPC has
    private DNS only for inbound Resolver endpoints, and deletes it once that option is cleared.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("s3gw-inbound-only-")

    service = f"com.amazonaws.{ctx.region}.s3"
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    kinds = {t["ServiceType"] for d in details for t in d["ServiceType"]}
    assert {"Gateway", "Interface"} <= kinds, f"{service} offers endpoint types {sorted(kinds)!r}"
    offered = next(d for d in details if any(t["ServiceType"] == "Interface" for t in d["ServiceType"]))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in set(offered["AvailabilityZones"]))
    assert zones, f"no available zone offers {service} interface endpoints"

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    parts = []
    ctx.on_cleanup(lambda: _remove_network(ec2, vpc_id, parts))
    _shaped("vpc", vpc_id)
    _until(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"], lambda s: s == "available",
           _budget_s(ctx, 120), f"VPC {vpc_id} available")
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET, AvailabilityZone=zones[0],
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    parts.append(("subnet", subnet))
    _shaped("subnet", subnet)
    sg = ec2.create_security_group(GroupName=name, Description="HTTPS from the VPC", VpcId=vpc_id,
                                   TagSpecifications=_tagged("security-group", name))["GroupId"]
    parts.append(("sg", sg))
    _shaped("sg", sg)
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": _CIDR}]}])
    main_rt = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    _shaped("rtb", main_rt)

    gateway = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway", VpcId=vpc_id, ServiceName=service, RouteTableIds=[main_rt],
        TagSpecifications=_tagged("vpc-endpoint", name))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _remove_endpoint(ec2, gateway))
    _shaped("vpce", gateway)
    _until(lambda: _state(ec2, gateway), lambda s: s == "available", _budget_s(ctx, 120),
           f"gateway endpoint {gateway} available")

    iface = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service, SubnetIds=[subnet],
        SecurityGroupIds=[sg], PrivateDnsEnabled=True,
        DnsOptions={"PrivateDnsOnlyForInboundResolverEndpoint": True},
        TagSpecifications=_tagged("vpc-endpoint", name))["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _remove_endpoint(ec2, iface, 400))
    _shaped("vpce", iface)
    assert iface != gateway, "the interface endpoint was given the gateway endpoint's id"
    ep = _until(lambda: _one(ec2, iface), lambda e: e["State"].lower() == "available",
                _budget_s(ctx, 600), f"interface endpoint {iface} available")
    assert ep["PrivateDnsEnabled"] is True, f"PrivateDnsEnabled read back {ep['PrivateDnsEnabled']!r}"
    assert ep["DnsOptions"].get("PrivateDnsOnlyForInboundResolverEndpoint") is True, (
        f"DnsOptions read back {ep['DnsOptions']!r}")

    out = ec2.delete_vpc_endpoints(VpcEndpointIds=[gateway])
    refused = out.get("Unsuccessful", [])
    assert len(refused) == 1, f"deleting the gateway endpoint returned Unsuccessful {refused!r}"
    assert refused[0]["ResourceId"] == gateway, f"Unsuccessful names {refused[0]['ResourceId']!r}"
    code = refused[0]["Error"]["Code"]
    message = refused[0]["Error"]["Message"]
    assert code == "InvalidParameter", f"gateway delete refused with code {code!r}"
    assert message == (f"Gateway endpoint cannot be deleted while Interface endpoint {iface} for the "
                       "service has PrivateDnsOnlyForInboundResolverEndpoint set to true."), (
        f"gateway delete refused with message {message!r}")
    kept = _one(ec2, gateway)
    assert kept["State"].lower() == "available", f"the refused gateway endpoint is {kept['State']!r}"
    assert kept["RouteTableIds"] == [main_rt], f"the refused gateway endpoint routes {kept['RouteTableIds']!r}"

    ec2.modify_vpc_endpoint(VpcEndpointId=iface, DnsOptions={"PrivateDnsOnlyForInboundResolverEndpoint": False})
    _until(lambda: _one(ec2, iface),
           lambda e: e["State"].lower() == "available"
           and e["DnsOptions"].get("PrivateDnsOnlyForInboundResolverEndpoint") is False,
           _budget_s(ctx, 600), f"interface endpoint {iface} serving every resolver")

    out = ec2.delete_vpc_endpoints(VpcEndpointIds=[gateway])
    assert out.get("Unsuccessful", []) == [], f"the same delete now returned {out['Unsuccessful']!r}"
    _until(lambda: _state(ec2, gateway), lambda s: s in ("absent", "deleted"), _budget_s(ctx, 300),
           f"gateway endpoint {gateway} deleted")
    still = _one(ec2, iface)
    assert still["State"].lower() == "available" and still["PrivateDnsEnabled"] is True, (
        f"the interface endpoint after the gateway delete reads {still['State']!r}, "
        f"PrivateDnsEnabled {still['PrivateDnsEnabled']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
