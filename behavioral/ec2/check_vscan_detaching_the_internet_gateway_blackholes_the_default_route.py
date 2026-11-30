"""vscan-detaching-the-internet-gateway-blackholes-the-default-route."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-detaching-the-internet-gateway-blackholes-the-default-route"
GROUP = "public-exposure"
SERVICES = ["ec2"]

import time


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    """Poll probe() until predicate(result); AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(interval_s)


def _delete_with_retry(fn, *, gone=(), busy=("DependencyViolation", "InvalidParameterDependency"),
                       attempts=40, delay=5.0):
    """Delete, tolerating 'already gone' and retrying 'still referenced'."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = _code(exc)
            if code in gone:
                return None
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _usable_az(ec2, instance_type="t3.micro"):
    """An AZ that is BOTH 'available' and offers instance_type — neither call answers both."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, scenario, *, public=True, dns_hostnames=True, cidr="10.173.0.0/16",
             subnet_cidr="10.173.1.0/24"):
    """A dedicated VPC with one subnet, an explicit route table and an egress-only security group.

    public=True is the shape CDK's `ec2.Vpc` with one PUBLIC subnetConfiguration synthesises: an
    internet gateway, 0.0.0.0/0 -> IGW on the subnet's explicit route table, MapPublicIpOnLaunch.
    public=False builds no gateway at all — internet gateways are a 5-per-region quota, and a claim
    that never leaves the VPC should not spend one. Every resource is tagged in its create call."""
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": scenario}]
    az = _usable_az(ec2)

    vpc_id = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                              gone=("InvalidVpcID.NotFound",)))
    if dns_hostnames:
        ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                              gone=("InvalidSubnetID.NotFound",)))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-vscan-"), VpcId=vpc_id,
        Description="sim2real vscan egress only",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_security_group(GroupId=sg_id),
                                              gone=("InvalidGroup.NotFound",)))
    rtb_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": tag}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_route_table(RouteTableId=rtb_id),
                                              gone=("InvalidRouteTableID.NotFound",)))
    assoc_id = ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
        gone=("InvalidAssociationID.NotFound",)))
    net = {"vpc": vpc_id, "subnet": subnet_id, "sg": sg_id, "az": az, "igw": None, "rtb": rtb_id}
    if not public:
        return net

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]

    def _drop_igw():
        _delete_with_retry(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            gone=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
                  "InvalidVpcID.NotFound"))
        _delete_with_retry(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                           gone=("InvalidInternetGatewayID.NotFound",))

    ctx.on_cleanup(_drop_igw)
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
    net["igw"] = igw_id
    return net


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Detaching the internet gateway does not delete the subnet's 0.0.0.0/0 route — it turns it to
    State `blackhole`, still naming the gateway — and re-attaching turns the same route `active`
    again. A target that drops the route on detach, or never leaves `active`, fails here.
    """
    scenario = "vscan-blackhole"
    ec2 = ctx.client("ec2")
    net = _network(ctx, scenario)

    def _default():
        routes = ec2.describe_route_tables(RouteTableIds=[net["rtb"]])["RouteTables"][0]["Routes"]
        return [(r.get("GatewayId"), r.get("State")) for r in routes
                if r.get("DestinationCidrBlock") == "0.0.0.0/0"]

    assert _default() == [(net["igw"], "active")], f"the public route starts as {_default()!r}"

    ec2.detach_internet_gateway(InternetGatewayId=net["igw"], VpcId=net["vpc"])
    after = _poll(_default, lambda r: r != [(net["igw"], "active")], timeout_s=120, interval_s=3.0,
                  what="the default route leaving 'active' after detach")
    assert after == [(net["igw"], "blackhole")], (
        f"after detaching {net['igw']!r} the default route must remain, naming it, as blackhole; "
        f"got {after!r}"
    )

    ec2.attach_internet_gateway(InternetGatewayId=net["igw"], VpcId=net["vpc"])
    back = _poll(_default, lambda r: r != [(net["igw"], "blackhole")], timeout_s=120, interval_s=3.0,
                 what="the default route leaving 'blackhole' after re-attach")
    assert back == [(net["igw"], "active")], (
        f"re-attaching must make the same route active again; got {back!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
