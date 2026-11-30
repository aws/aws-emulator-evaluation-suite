"""ecsdeploy-default-route-to-absent-nat-gateway-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-default-route-to-absent-nat-gateway-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A default route to a NAT gateway id that does not exist is refused and leaves the route
    table unchanged; the identical destination to an attached internet gateway is accepted and
    becomes the active route.
    """
    ec2 = ctx.client("ec2")
    cidr = "10.108.0.0/16"
    vpc = _vpc(ctx, ec2, cidr)
    (az,) = _azs(ec2, 1)
    _, rt = _isolated_subnet(ctx, ec2, vpc, "10.108.0.0/19", az)
    absent_nat_id = "nat-0123456789abcdef0"
    code, message = _client_error(lambda: ec2.create_route(
        RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=absent_nat_id))
    assert code == "InvalidNatGatewayID.NotFound", (
        f"a route to an absent NAT gateway must be refused; got {code!r}")
    expected_message = f"The natGateway ID '{absent_nat_id}' does not exist"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"
    routes = ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]
    assert [r.get("DestinationCidrBlock") for r in routes] == [cidr], (
        f"the refused route must not be stored; table holds {routes!r}")

    name = ctx.unique_name("sim2real-ecsdeploy-igw-")
    igw = ec2.create_internet_gateway(
        TagSpecifications=_tagspec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), f"igw {igw}"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                                     f"igw detach {igw}"))
    created = ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assert created["Return"] is True, f"CreateRoute to an attached IGW must return True; got {created!r}"
    routes = ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]
    default = [(r.get("GatewayId"), r.get("State")) for r in routes if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert default == [(igw, "active")], f"the IGW default route must be active; got {default!r}"


def _client_error(fn) -> tuple[str, str]:
    """Call fn(); return its botocore (code, message). RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _teardown(fn, what: str, *, timeout_s: float = 600.0) -> None:
    """Delete, retrying only while a dependent is still releasing. A failure raises, so the
    runner records it in cleanup_detail; a NotFound is success, the resource is already gone.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        time.sleep(10.0)


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE: an id-only EC2 resource is reachable for cleanup by tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _azs(ec2, n: int) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region must offer {n} availability zones; got {zones!r}"
    return zones[:n]


def _isolated_subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> tuple[str, str]:
    """A PRIVATE_ISOLATED subnet as CDK builds one: its own route table, no default route."""
    name = ctx.unique_name("sim2real-ecsdeploy-sn-")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tagspec("route-table", name))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id),
                                     f"route table {rt_id}"))
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                                     f"association {assoc}"))
    return subnet, rt_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
