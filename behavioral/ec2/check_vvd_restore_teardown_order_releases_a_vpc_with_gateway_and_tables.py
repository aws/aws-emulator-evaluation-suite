"""vvd-restore-teardown-order-releases-a-vpc-with-gateway-and-tables."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-restore-teardown-order-releases-a-vpc-with-gateway-and-tables"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Deleting a VPC's children in dependency order — subnets, gateway, non-main route tables,
    non-default security groups, then the VPC itself — releases it; attempting the gateway or VPC
    delete before its dependents are gone is refused with DependencyViolation.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-rst-")
    vpc = _vpc(ctx, ec2, tag)
    zones = _azs(ec2, 2)
    for i, az in enumerate(zones, start=1):
        _subnet(ctx, ec2, vpc, f"10.0.{i}.0/24", az, tag)
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": [{"Key": "Name", "Value": tag}]}])[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
        gone=("InvalidInternetGatewayID.NotFound",)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        gone=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound", "InvalidVpcID.NotFound")))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": [{"Key": "Name", "Value": tag}]}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_route_table(RouteTableId=rtb), gone=("InvalidRouteTableID.NotFound",)))
    sg = ec2.create_security_group(GroupName=tag, Description="vvd restore probe", VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_security_group(GroupId=sg), gone=("InvalidGroup.NotFound",)))

    got = _error(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
    assert got == ("DependencyViolation", f"The internetGateway '{igw}' has dependencies and cannot be deleted."), got
    got = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert got == ("DependencyViolation", f"The vpc '{vpc}' has dependencies and cannot be deleted."), got

    flt = [{"Name": "vpc-id", "Values": [vpc]}]
    for s in ec2.describe_subnets(Filters=flt)["Subnets"]:
        ec2.delete_subnet(SubnetId=s["SubnetId"])
    gws = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]
    assert [g["InternetGatewayId"] for g in gws] == [igw], f"the attachment filter found {gws!r}"
    ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ec2.delete_internet_gateway(InternetGatewayId=igw)
    tables = ec2.describe_route_tables(Filters=flt)["RouteTables"]
    non_main = [t["RouteTableId"] for t in tables
                if not any(a.get("Main") for a in t.get("Associations", []))]
    assert non_main == [rtb], f"the restore would drop route tables {non_main!r}, expected [{rtb!r}]"
    ec2.delete_route_table(RouteTableId=rtb)
    groups = [g["GroupId"] for g in ec2.describe_security_groups(Filters=flt)["SecurityGroups"]
              if g["GroupName"] != "default"]
    assert groups == [sg], f"the restore would drop security groups {groups!r}, expected [{sg!r}]"
    ec2.delete_security_group(GroupId=sg)
    ec2.delete_vpc(VpcId=vpc)

    got = _error(lambda: ec2.describe_vpcs(VpcIds=[vpc]))
    assert got == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc}' does not exist"), got

    got = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert got == ("InvalidVpcID.NotFound", f"The vpc ID '{vpc}' does not exist"), got


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises. A call that SUCCEEDS is the strongest
    finding a negative can make, so it raises rather than returning a falsy sentinel that reads
    like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it: {result!r}")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _delete_with_retry(fn, *, gone: tuple[str, ...], busy: tuple[str, ...] = ("DependencyViolation",),
                       attempts: int = 40, delay: float = 5.0) -> None:
    """Delete, tolerating 'already gone' and retrying while a dependency drains; any other
    failure — including one still busy on the last attempt — raises rather than leaking quietly."""
    from botocore.exceptions import ClientError

    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_vpc(VpcId=vpc), gone=("InvalidVpcID.NotFound",)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_subnet(SubnetId=sid), gone=("InvalidSubnetID.NotFound",)))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
