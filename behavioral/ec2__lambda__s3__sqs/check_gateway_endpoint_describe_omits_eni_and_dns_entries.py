"""gateway-endpoint-describe-omits-eni-and-dns-entries."""
from __future__ import annotations

import ipaddress
import json
import time

from behavioral_harness import tags

CHECK = "gateway-endpoint-describe-omits-eni-and-dns-entries"
GROUP = "vpc-endpoint"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeVpcEndpoints filtered by vpc-endpoint-type separates a Gateway endpoint from an
    Interface endpoint built in the same VPC at the same moment: only the Interface one gains an
    ENI, a security group and DNS entries, and the Gateway one carries a route table instead."""
    ec2 = ctx.client("ec2")
    vpc_id, cidr = _own_vpc(ctx)
    sqs_service = f"com.amazonaws.{ctx.region}.sqs"
    az = _interface_az(ctx, sqs_service)
    net = _isolated_subnet(ctx, vpc_id, cidr, az)
    sg = _security_group(ctx, vpc_id, cidr)

    gateway = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.s3",
        VpcEndpointType="Gateway", RouteTableIds=[net["route_table"]],
    )
    iface = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=sqs_service, VpcEndpointType="Interface",
        SubnetIds=[net["subnet"]], SecurityGroupIds=[sg],
    )

    gw = _poll(
        lambda: _describe_endpoint(ctx, gateway["VpcEndpointId"]),
        lambda e: e["State"] == "available", timeout_s=120.0,
        description=f"gateway endpoint {gateway['VpcEndpointId']} available",
    )
    ifc = _poll(
        lambda: _describe_endpoint(ctx, iface["VpcEndpointId"]),
        lambda e: e["State"] == "available", timeout_s=240.0,
        description=f"interface endpoint {iface['VpcEndpointId']} available",
    )

    # the filter itself, not just the two describes, must tell them apart
    by_gateway = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                 {"Name": "vpc-endpoint-type", "Values": ["Gateway"]}]
    )["VpcEndpoints"]
    assert [e["VpcEndpointId"] for e in by_gateway] == [gateway["VpcEndpointId"]], (
        f"vpc-endpoint-type=Gateway filtered to {[e['VpcEndpointId'] for e in by_gateway]!r} in "
        f"{vpc_id!r}, expected only {gateway['VpcEndpointId']!r}"
    )
    by_interface = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                 {"Name": "vpc-endpoint-type", "Values": ["Interface"]}]
    )["VpcEndpoints"]
    assert [e["VpcEndpointId"] for e in by_interface] == [iface["VpcEndpointId"]], (
        f"vpc-endpoint-type=Interface filtered to {[e['VpcEndpointId'] for e in by_interface]!r} "
        f"in {vpc_id!r}, expected only {iface['VpcEndpointId']!r}"
    )

    # declared values survive on the Gateway endpoint
    assert gw["VpcEndpointType"] == "Gateway", (
        f"the endpoint describes as type {gw['VpcEndpointType']!r}, created as Gateway"
    )
    assert gw["ServiceName"] == f"com.amazonaws.{ctx.region}.s3", (
        f"the endpoint describes as service {gw['ServiceName']!r}, created for "
        f"com.amazonaws.{ctx.region}.s3"
    )
    assert gw["RouteTableIds"] == [net["route_table"]], (
        f"the endpoint reports route tables {gw['RouteTableIds']!r}, created against "
        f"[{net['route_table']!r}]"
    )
    assert gw["VpcId"] == vpc_id, f"the endpoint reports VpcId {gw['VpcId']!r}, created in {vpc_id!r}"

    # a default is APPLIED: no PolicyDocument was sent, and the service supplies an open one, dated
    # 2008-10-17 -- the service-installed document, not the 2012-10-17 a caller would author
    policy = json.loads(gw["PolicyDocument"])
    assert policy["Statement"] == [
        {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}
    ], (
        f"the default Gateway endpoint policy is {policy!r}; a Gateway endpoint created with no "
        f"PolicyDocument gets a full-access one"
    )
    assert policy["Version"] == "2008-10-17", (
        f"the default Gateway endpoint policy carries Version {policy.get('Version')!r}, expected "
        f"the service-installed 2008-10-17 document"
    )

    # the Gateway endpoint's interface fields are EMPTY, not absent-and-not-populated: it is a
    # route, with nothing in a subnet to point at
    assert gw["NetworkInterfaceIds"] == [], (
        f"the Gateway endpoint reports ENIs {gw['NetworkInterfaceIds']!r}, expected none"
    )
    assert gw["SubnetIds"] == [], f"the Gateway endpoint reports subnets {gw['SubnetIds']!r}, expected none"
    assert gw["Groups"] == [], f"the Gateway endpoint reports security groups {gw['Groups']!r}, expected none"
    assert gw["DnsEntries"] == [], (
        f"the Gateway endpoint reports DNS entries {gw['DnsEntries']!r}, expected none: it publishes "
        f"no private names, which is why callers keep resolving the PUBLIC service name"
    )
    assert gw["PrivateDnsEnabled"] is False, (
        f"the Gateway endpoint reports PrivateDnsEnabled {gw['PrivateDnsEnabled']!r}; private DNS is "
        f"an Interface-endpoint feature"
    )
    assert gw["DnsOptions"]["DnsRecordIpType"] == "service-defined", (
        f"the Gateway endpoint reports DnsOptions {gw['DnsOptions']!r}, expected a service-defined "
        f"record type rather than an interface's ipv4"
    )

    # the Interface endpoint, built and described at the SAME moment, is the opposite on every one
    # of those fields: it has what the Gateway endpoint lacks, and lacks what the Gateway has
    assert ifc["RouteTableIds"] == [], (
        f"the Interface endpoint reports route tables {ifc['RouteTableIds']!r}; it is an ENI, not a "
        f"route, and has none"
    )
    assert ifc["NetworkInterfaceIds"] != [] and len(ifc["NetworkInterfaceIds"]) == len(ifc["SubnetIds"]), (
        f"the Interface endpoint reports ENIs {ifc['NetworkInterfaceIds']!r} against subnets "
        f"{ifc['SubnetIds']!r}; expected one ENI per subnet"
    )
    assert ifc["SubnetIds"] == [net["subnet"]], (
        f"the Interface endpoint reports subnets {ifc['SubnetIds']!r}, created in [{net['subnet']!r}]"
    )
    assert ifc["Groups"] and {g["GroupId"] for g in ifc["Groups"]} == {sg}, (
        f"the Interface endpoint reports security groups {ifc['Groups']!r}, created with [{sg!r}]"
    )
    assert ifc["DnsEntries"] != [], (
        f"the Interface endpoint reports DNS entries {ifc['DnsEntries']!r}, expected at least one: "
        f"unlike a Gateway endpoint it publishes names a caller can resolve"
    )


# ===== helpers =====

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` codes mean gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _own_vpc(ctx) -> tuple[str, str]:
    """(vpc id, cidr) of a VPC this check creates. It has no internet gateway and no NAT gateway, so
    the subnet carved into it below is isolated by construction."""
    ec2 = ctx.client("ec2")
    cidr = "10.82.0.0/16"
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpc-")},
        {"Key": "sim2real", "Value": "api-and-observability"}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    # DNS hostnames as in a default VPC: an interface endpoint's private DNS needs them.
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id, cidr


def _delete_vpc(ec2, vpc_id: str, timeout_s: float = 300.0) -> None:
    """Teardown: DependencyViolation is retried every 2 s while endpoint routes drain; gone is done,
    anything else raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _free_cidr(ctx, vpc_id: str, vpc_cidr: str) -> str:
    """The first /24 inside the VPC that overlaps no existing subnet.

    DERIVED, never a literal: the account is shared, so another run's leftovers occupy an unpredictable
    part of the range and a hardcoded block turns into InvalidSubnet.Conflict.
    """
    taken = []
    for page in ctx.client("ec2").get_paginator("describe_subnets").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    ):
        taken.extend(ipaddress.ip_network(s["CidrBlock"]) for s in page["Subnets"])
    for candidate in ipaddress.ip_network(vpc_cidr).subnets(new_prefix=24):
        if not any(candidate.overlaps(t) for t in taken):
            return str(candidate)
    raise AssertionError(
        f"no free /24 in {vpc_cidr} — {len(taken)} subnets already occupy it: "
        f"{sorted(str(t) for t in taken)!r}"
    )


def _interface_az(ctx, service_name: str) -> str:
    """An AZ both reported 'available' in the region and offered by the named Interface service."""
    ec2 = ctx.client("ec2")
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no availability zone in {ctx.region!r} reports state 'available'"
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service_name])["ServiceDetails"]
    assert details, f"no service catalogue entry for {service_name!r}"
    offered = set(details[0].get("AvailabilityZones") or [])
    common = sorted(offered & set(zones))
    assert common, (
        f"{service_name!r} offers {sorted(offered)!r}, none available in {ctx.region!r} ({zones!r})"
    )
    return common[0]


def _isolated_subnet(ctx, vpc_id: str, vpc_cidr: str, az: str) -> dict:
    """A subnet plus its OWN route table, holding only the VPC-local route.

    Isolated by construction: a fresh route table carries the local route and nothing else, so there is
    no path to an internet gateway or a NAT gateway. Associating it with the subnet is what takes the
    subnet out of the VPC's main table, and it is the one thing that makes the isolation a
    property of THIS subnet rather than of the account.
    """
    ec2 = ctx.client("ec2")
    tags_ = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-net-")},
             {"Key": "sim2real", "Value": "api-and-observability"}]
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ctx, vpc_id, vpc_cidr), AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ctx, subnet))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tags_}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
    ))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_route_table(AssociationId=association),
        "InvalidAssociationID.NotFound",
    ))
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _delete_subnet(ctx, subnet: str) -> None:
    """Bounded retry, because a VPC-endpoint ENI is released asynchronously after the endpoint goes."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 300.0
    while True:
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(10)


def _security_group(ctx, vpc_id: str, cidr: str) -> str:
    ec2 = ctx.client("ec2")
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-sg-"), Description="sim2real scenario carve",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"
    ))
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "IpRanges": [{"CidrIp": cidr}]}],
    )
    return group


def _endpoint(ctx, **kwargs) -> dict:
    """CreateVpcEndpoint with its delete registered immediately, before anything asserts."""
    ec2 = ctx.client("ec2")
    endpoint = ec2.create_vpc_endpoint(
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
        **kwargs,
    )["VpcEndpoint"]
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, endpoint["VpcEndpointId"]))
    return endpoint


def _delete_endpoint(ctx, endpoint_id: str) -> None:
    """Delete and wait for the ENI to go, so a following subnet or security-group delete is not
    racing it."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    deadline = time.monotonic() + 300.0
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            # DescribeVpcEndpoints RAISES for a fully deleted id rather than returning an empty list.
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"] == "deleted":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"endpoint {endpoint_id} did not reach 'deleted' within 300s")
        time.sleep(5)


def _describe_endpoint(ctx, endpoint_id: str) -> dict:
    return ctx.client("ec2").describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
