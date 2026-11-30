"""ec2-iot-data-interface-endpoint-pins-ipv4-and-zonal-dns-entries."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2-iot-data-interface-endpoint-pins-ipv4-and-zonal-dns-entries"
GROUP = "vpc-endpoint-config"
SERVICES = ["ec2"]

_AVAILABLE_POLL_S = 240.0
_TEARDOWN_POLL_S = 240.0


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An IPv4-pinned iot.data interface endpoint converges to `available` with one ENI, DnsRecordIpType
    ipv4, private DNS off, and a regional plus a zonal DNS name: state the create response, emitted
    while `pending`, cannot show."""
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.iot.data"
    estate = _estate(ctx, ec2, service)

    created = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=service,
        SubnetIds=[estate["subnet"]], SecurityGroupIds=[estate["sg"]],
        PrivateDnsEnabled=False, IpAddressType="ipv4",
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": estate["tags"]}],
    )["VpcEndpoint"]
    endpoint_id = created["VpcEndpointId"]
    # The create call STARTS the transition, so its state is graded as membership of the starting
    # values only (no intermediate state is ever required); the poll below grades the terminal one.
    assert created["State"] in ("pending", "available"), (
        f"a freshly created interface endpoint should report State 'pending' or 'available', got "
        f"{created['State']!r}"
    )

    described = _poll_available(ec2, endpoint_id)
    assert described["State"] == "available", (
        f"{endpoint_id} did not reach 'available' within {_AVAILABLE_POLL_S}s; State is "
        f"{described['State']!r}"
    )
    assert described["IpAddressType"] == "ipv4", (
        f"{endpoint_id} reports IpAddressType {described['IpAddressType']!r}, expected 'ipv4'"
    )
    assert described["DnsOptions"] == {"DnsRecordIpType": "ipv4"}, (
        f"the requested address family must propagate into the DNS record type; DnsOptions is "
        f"{described['DnsOptions']!r}"
    )
    assert described["PrivateDnsEnabled"] is False, (
        f"{endpoint_id} reports PrivateDnsEnabled {described['PrivateDnsEnabled']!r}; iot.data "
        f"publishes no private DNS name, so it must stay false"
    )
    assert described["RequesterManaged"] is False, (
        f"{endpoint_id} reports RequesterManaged {described['RequesterManaged']!r}; an endpoint the "
        f"caller created is caller-managed and therefore directly deletable"
    )
    assert described["VpcEndpointType"] == "Interface", (
        f"{endpoint_id} reports VpcEndpointType {described['VpcEndpointType']!r}"
    )
    assert described["SubnetIds"] == [estate["subnet"]], (
        f"{endpoint_id} reports SubnetIds {described['SubnetIds']!r}, expected "
        f"[{estate['subnet']!r}]"
    )
    groups = [g["GroupId"] for g in described["Groups"]]
    assert groups == [estate["sg"]], (
        f"{endpoint_id} reports security groups {groups!r}, expected [{estate['sg']!r}]"
    )
    assert len(described["NetworkInterfaceIds"]) == 1, (
        f"one subnet means one ENI; {endpoint_id} reports "
        f"{described['NetworkInterfaceIds']!r}"
    )
    assert described["RouteTableIds"] == [], (
        f"an INTERFACE endpoint uses ENIs, not routes, so RouteTableIds must be empty; got "
        f"{described['RouteTableIds']!r}"
    )

    # The DNS surface: a regional name and an AZ-qualified one, both under the service's own suffix.
    names = sorted(e["DnsName"] for e in described["DnsEntries"])
    assert len(names) == 2, (
        f"{endpoint_id} published {names!r}; an interface endpoint in one zone publishes a regional "
        f"name and a zonal one"
    )
    # Shape, not a host literal: the DNS suffix after `vpce.` differs by partition and on an
    # emulator, so pin the service and region labels and require both names to share one suffix.
    marker = f".data.iot.{ctx.region}.vpce."
    for name in names:
        assert marker in name, (
            f"the published DNS name {name!r} does not carry the service labels {marker!r}"
        )
        assert name.startswith(endpoint_id), (
            f"the published DNS name {name!r} does not start with the endpoint id {endpoint_id!r}"
        )
    suffixes = sorted({n[n.index(marker):] for n in names})
    assert len(suffixes) == 1, (
        f"the regional and zonal names must share one service suffix; they end in {suffixes!r}"
    )
    zonal = [n for n in names if f"-{estate['az']}{marker}" in n]
    assert len(zonal) == 1, (
        f"exactly one of {names!r} must be qualified with the endpoint's availability zone "
        f"{estate['az']!r}"
    )
    zone_ids = {e["HostedZoneId"] for e in described["DnsEntries"]}
    assert len(zone_ids) == 1, (
        f"both DNS entries belong to the service's one hosted zone; got {sorted(zone_ids)!r}"
    )

    # The ENI is real: it lives in the requested subnet and carries a private IPv4 from its CIDR.
    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=described["NetworkInterfaceIds"]
    )["NetworkInterfaces"][0]
    assert eni["SubnetId"] == estate["subnet"], (
        f"the endpoint's ENI is in subnet {eni['SubnetId']!r}, expected {estate['subnet']!r}"
    )
    assert eni["PrivateIpAddress"].startswith("10.43.1."), (
        f"the endpoint's ENI has private address {eni['PrivateIpAddress']!r}, which is outside the "
        f"subnet CIDR 10.43.1.0/24 it was placed in"
    )
    assert eni.get("Ipv6Addresses") in (None, []), (
        f"an ipv4-pinned endpoint's ENI must carry no IPv6 address; got "
        f"{eni.get('Ipv6Addresses')!r}"
    )


# ===== helpers (self-contained) =====
def _poll_available(ec2, endpoint_id: str) -> dict:
    """Poll DescribeVpcEndpoints until the endpoint leaves 'pending'."""
    deadline = time.monotonic() + _AVAILABLE_POLL_S
    described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    while described["State"] == "pending" and time.monotonic() < deadline:
        time.sleep(5.0)
        described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    return described


def _estate(ctx, ec2, service_name: str) -> dict:
    """A VPC, one subnet in an AZ the service offers, and a 443-from-VPC security group.

    Cleanups are registered immediately after each create, so LIFO tears down endpoint -> sg ->
    subnet -> vpc, which is the only order the ENI dependencies allow.
    """
    tags_ = [{"Key": "Name", "Value": "sim2real-scn-iotvpce"},
             {"Key": "sim2real", "Value": "streaming-and-iot"}]
    cidr = "10.43.0.0/16"
    vpc = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    # ONE teardown for the whole VPC, registered immediately after the create it undoes. It
    # DISCOVERS every endpoint, security group and subnet under the VPC, so nothing created later
    # needs a registration of its own — and must not have one, because LIFO would then run it first.
    ctx.on_cleanup(lambda: _teardown_vpc(ctx, vpc))

    # Derive the AZ from the intersection of the zones the SERVICE offers and the zones that are
    # available: an interface endpoint service is not present in every zone, and a hardcoded zone
    # name is a per-account alias for a different physical zone in the next account.
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service_name]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert usable, (
        f"no available availability zone offers {service_name!r}; offered zones were "
        f"{sorted(offered)!r}"
    )
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.43.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-iotvpce-"), VpcId=vpc,
        Description="sim2real: HTTPS from inside the VPC to an interface endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": cidr, "Description": "HTTPS from VPC"}],
    }])
    return {"vpc": vpc, "subnet": subnet, "sg": sg, "az": usable[0], "cidr": cidr, "tags": tags_}


def _teardown_vpc(ctx, vpc: str) -> None:
    """Delete everything under the VPC, then the VPC. A failure raises.

    The order is forced by the ENI dependency and is why this is ONE function rather than a cleanup
    per resource: an interface endpoint holds an ENI in the subnet and references the security groups,
    so the endpoints go first and their ENIs' disappearance is WAITED for; only then can the
    non-default security groups, the subnets and finally the VPC go. Per-resource registrations pop
    in LIFO order — newest first — which is exactly the wrong order here.
    """
    leaks: list = []
    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    endpoints = [e["VpcEndpointId"]
                 for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]]
    if endpoints:
        _retry_delete(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints),
                      f"endpoints {endpoints}", "InvalidVpcEndpointId.NotFound")
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while time.monotonic() < deadline:
        left = ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
        enis = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
        if not [e for e in left if e.get("State") != "deleted"] and not enis:
            break
        time.sleep(2.0)
    else:
        leaks.append(f"endpoints or ENIs in {vpc} were still present after {_TEARDOWN_POLL_S}s")
    for group in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
        if group["GroupName"] != "default":
            _retry_delete(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid),
                          f"security group {group['GroupId']}", "InvalidGroup.NotFound")
    for subnet in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
        _retry_delete(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid),
                      f"subnet {subnet['SubnetId']}", "InvalidSubnetID.NotFound")
    _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}", "InvalidVpcID.NotFound")
    if leaks:
        raise RuntimeError("; ".join(leaks))


def _retry_delete(fn, what: str, gone_code: str) -> None:
    """Retry a VPC-scoped delete past DependencyViolation; *gone_code* means already deleted.
    Any other or a final failure raises."""
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == gone_code:
                return
            if code != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what} within {_TEARDOWN_POLL_S}s: {exc}") from exc
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
