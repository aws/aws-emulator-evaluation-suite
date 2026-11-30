"""subnet-delete-rejected-while-endpoint-eni-present-then-succeeds."""
from __future__ import annotations

import ipaddress
import time

from behavioral_harness import tags

CHECK = "subnet-delete-rejected-while-endpoint-eni-present-then-succeeds"
GROUP = "vpc-endpoint"
SERVICES = ["ec2", "lambda", "s3", "sqs"]

#: An Interface endpoint's ENI is released asynchronously after the endpoint is deleted.
_ENI_RELEASE_DEADLINE_S = 420.0


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSubnet on a subnet holding an Interface endpoint's ENI is refused DependencyViolation
    and deletes nothing; the identical delete succeeds once the endpoint and its ENI are gone.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteSubnet.html
    """
    ec2 = ctx.client("ec2")
    vpc_id, cidr = _own_vpc(ctx)
    net = _isolated_subnet(ctx, vpc_id, cidr)
    group = _security_group(ctx, vpc_id, cidr)

    created = _endpoint(
        ctx, VpcId=vpc_id, ServiceName=f"com.amazonaws.{ctx.region}.sqs",
        VpcEndpointType="Interface", SubnetIds=[net["subnet"]], SecurityGroupIds=[group],
        PrivateDnsEnabled=True,
    )
    ready = _poll(
        lambda: _describe_endpoint(ctx, created["VpcEndpointId"]),
        lambda e: e["State"] in ("available", "failed"),
        description=f"endpoint {created['VpcEndpointId']} reached a terminal state",
    )
    assert ready["State"] == "available", (
        f"the interface endpoint reached {ready['State']!r}, not 'available' — the dependency below "
        f"would otherwise not exist"
    )
    assert len(_enis_in(ctx, net["subnet"])) == 1, (
        f"the subnet holds {_enis_in(ctx, net['subnet'])!r} ENIs, expected exactly the endpoint's one"
    )

    code, message = _error(lambda: ec2.delete_subnet(SubnetId=net["subnet"]))
    assert code == "DependencyViolation", (
        f"deleting a subnet that holds the endpoint's ENI returned {code!r}, expected "
        f"DependencyViolation"
    )
    want = f"The subnet '{net['subnet']}' has dependencies and cannot be deleted."
    assert message == want, f"the refused DeleteSubnet reads {message!r}, expected {want!r}"

    still = ec2.describe_subnets(SubnetIds=[net["subnet"]])["Subnets"]
    assert len(still) == 1, (
        f"DescribeSubnets returns {still!r} after the refused delete; a refusal must delete nothing"
    )
    assert still[0]["State"] == "available", (
        f"the subnet reports state {still[0]['State']!r} after a refused delete"
    )

    # the repair: remove the ONE dependency and the identical call succeeds
    _delete_endpoint(ctx, created["VpcEndpointId"])
    remaining = _poll(
        lambda: _enis_in(ctx, net["subnet"]),
        lambda e: e == [],
        timeout_s=_ENI_RELEASE_DEADLINE_S, description=f"the ENI in {net['subnet']} was released",
    )
    assert remaining == [], (
        f"the subnet still holds ENIs {remaining!r} after the endpoint was deleted"
    )
    ec2.delete_subnet(SubnetId=net["subnet"])
    assert _subnet_absent(ctx, net["subnet"]) is True, (
        f"{net['subnet']!r} still describes after the repeated delete succeeded — the same call that "
        f"was refused has to work once the dependency is gone, or the refusal was about something else"
    )


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _enis_in(ctx, subnet: str) -> list[str]:
    """PAGINATED ids of every ENI in *subnet*."""
    found: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}]
    ):
        found.extend(e["NetworkInterfaceId"] for e in page["NetworkInterfaces"])
    return found


def _subnet_absent(ctx, subnet: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2").describe_subnets(SubnetIds=[subnet])
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "InvalidSubnetID.NotFound"
    return False


def _unless_gone(fn) -> None:
    """Run a teardown delete: return on a not-found code, retry DependencyViolation every 2 s for
    up to 300 s while an endpoint ENI is released, and raise anything else."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 300.0
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(2)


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
    """(vpc id, cidr) of a tagged VPC this check creates, with no gateway of any kind.

    Its delete is registered first, so it runs last, after everything inside it is gone.
    """
    ec2 = ctx.client("ec2")
    cidr = "10.61.0.0/16"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpc-")},
        {"Key": "sim2real", "Value": "api-and-observability"}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ctx, vpc))
    # A private-DNS interface endpoint requires DNS hostnames, which a new VPC has off.
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    return vpc, cidr


def _delete_vpc(ctx, vpc: str) -> None:
    """Bounded retry while the endpoint ENI and the subnet finish going; RAISES at the deadline."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 300.0
    while True:
        try:
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(10)


def _free_cidr(ctx, vpc_id: str, vpc_cidr: str) -> str:
    """The first /24 inside the VPC that overlaps no existing subnet.

    Derived, never a literal: a hardcoded block can collide and fail InvalidSubnet.Conflict.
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


def _usable_az(ctx) -> str:
    """An available AZ, derived: AZ names are per-account aliases for different physical zones."""
    zones = sorted(
        z["ZoneName"] for z in ctx.client("ec2").describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "no availability zone in this region reports state 'available'"
    return zones[0]


def _isolated_subnet(ctx, vpc_id: str, vpc_cidr: str) -> dict:
    """A subnet plus its OWN route table, holding only the VPC-local route.

    No Lambda is attached: a Lambda-managed ENI cannot be detached and blocks subnet deletion.
    """
    ec2 = ctx.client("ec2")
    tags = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-net-")},
            {"Key": "sim2real", "Value": "api-and-observability"}]
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_free_cidr(ctx, vpc_id, vpc_cidr), AvailabilityZone=_usable_az(ctx),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ctx, subnet))
    table = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tags}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: ec2.delete_route_table(RouteTableId=table)))
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        lambda: _unless_gone(lambda: ec2.disassociate_route_table(AssociationId=association))
    )
    return {"vpc": vpc_id, "cidr": vpc_cidr, "subnet": subnet, "route_table": table}


def _delete_subnet(ctx, subnet: str) -> None:
    """Bounded retry, because a VPC-endpoint ENI is released asynchronously after the endpoint goes."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            ec2.delete_subnet(SubnetId=subnet)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("DependencyViolation", "InvalidSubnetID.NotFound"):
                raise RuntimeError(f"subnet {subnet}: {exc}") from exc
            if exc.response["Error"]["Code"] == "InvalidSubnetID.NotFound":
                return
            time.sleep(10)
    raise RuntimeError(f"subnet {subnet} still has dependencies after 300s")


def _security_group(ctx, vpc_id: str, cidr: str) -> str:
    ec2 = ctx.client("ec2")
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-sg-"), Description="sim2real scenario carve",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "api-and-observability"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: ec2.delete_security_group(GroupId=group)))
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
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, endpoint["VpcEndpointId"], raise_on_leak=True))
    return endpoint


def _delete_endpoint(ctx, endpoint_id: str, *, raise_on_leak: bool = False) -> None:
    """Delete and wait for the ENI to go, so a following subnet delete is not racing it.

    A describe error raises; a timeout raises as a teardown (``raise_on_leak=True``), and from
    ``run`` the ENI poll that follows decides.
    """
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    _unless_gone(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]))
    deadline = time.monotonic() + 300.0
    while time.monotonic() < deadline:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            # DescribeVpcEndpoints RAISES for a fully deleted id rather than returning an empty list.
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"] == "deleted":
            return
        time.sleep(5)
    if raise_on_leak:
        raise RuntimeError(f"endpoint {endpoint_id} did not reach 'deleted' within 300s")


def _describe_endpoint(ctx, endpoint_id: str) -> dict:
    return ctx.client("ec2").describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


def _s3_prefix_list(ctx) -> str:
    """The managed prefix list id for THIS region's S3, derived from the catalogue."""
    want = f"com.amazonaws.{ctx.region}.s3"
    for page in ctx.client("ec2").get_paginator("describe_prefix_lists").paginate():
        for entry in page["PrefixLists"]:
            if entry["PrefixListName"] == want:
                return entry["PrefixListId"]
    raise AssertionError(f"no managed prefix list named {want!r} exists in {ctx.region!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
