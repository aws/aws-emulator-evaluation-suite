"""vscan-replace-route-to-an-unattached-internet-gateway-leaves-the-prior-target."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-replace-route-to-an-unattached-internet-gateway-leaves-the-prior-target"
GROUP = "public-exposure"
SERVICES = ["ec2"]

# ----- helpers (self-contained) -----

import time


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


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
    that never leaves the VPC should not spend one. Every resource is tagged in its create call: an
    untagged EC2 resource cannot be found and torn down later."""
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


# ----- end helpers -----


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReplaceRoute onto an internet gateway not attached to the route table's VPC is refused with
    InvalidParameterValue and leaves the route's existing target untouched; after
    AttachInternetGateway the identical ReplaceRoute succeeds and retargets the route to it.
    """
    scenario = "vscan-route-order"
    ec2 = ctx.client("ec2")
    net = _network(ctx, scenario, public=False)
    tag = [{"Key": "sim2real", "Value": scenario}]

    eni_id = ec2.create_network_interface(
        SubnetId=net["subnet"], Groups=[net["sg"]],
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
        gone=("InvalidNetworkInterfaceID.NotFound",)))
    ec2.create_route(RouteTableId=net["rtb"], DestinationCidrBlock="0.0.0.0/0",
                     NetworkInterfaceId=eni_id)

    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]

    def _drop():
        _delete_with_retry(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=net["vpc"]),
                           gone=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
        _delete_with_retry(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                           gone=("InvalidInternetGatewayID.NotFound",))

    ctx.on_cleanup(_drop)

    code, message = None, None
    try:
        ec2.replace_route(RouteTableId=net["rtb"], DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    except ClientError as exc:
        code, message = _code(exc), exc.response.get("Error", {}).get("Message")
    assert (code, message) == (
        "InvalidParameterValue",
        f"route table {net['rtb']} and network gateway {igw} belong to different networks",
    ), (
        f"a ReplaceRoute retargeting 0.0.0.0/0 onto the unattached gateway {igw!r} must be refused "
        f"with InvalidParameterValue and that exact message, got {(code, message)!r}"
    )
    routes = ec2.describe_route_tables(RouteTableIds=[net["rtb"]])["RouteTables"][0]["Routes"]
    defaults = [(r.get("GatewayId"), r.get("NetworkInterfaceId"), r.get("State")) for r in routes
                if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert defaults == [(None, eni_id, "blackhole")], (
        f"the refused ReplaceRoute must leave the route targeting {eni_id!r} unchanged; got {defaults!r}"
    )

    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=net["vpc"])
    ec2.replace_route(RouteTableId=net["rtb"], DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    routes = ec2.describe_route_tables(RouteTableIds=[net["rtb"]])["RouteTables"][0]["Routes"]
    defaults = [(r.get("GatewayId"), r.get("NetworkInterfaceId"), r.get("State")) for r in routes
                if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert defaults == [(igw, None, "active")], (
        f"after attaching, ReplaceRoute must retarget the default route to {igw!r}; got {defaults!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
