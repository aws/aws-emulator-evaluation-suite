"""vscan-delete-attached-internet-gateway-rejected-dependency-violation."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-delete-attached-internet-gateway-rejected-dependency-violation"
GROUP = "public-exposure"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"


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


def _usable_az(ec2, instance_type=_INSTANCE_TYPE):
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteInternetGateway on an attached gateway is refused with DependencyViolation, and the
    rejection leaves both the attachment and the subnet's live default route untouched; once
    detached, the identical delete succeeds and the gateway no longer describes.
    """
    scenario = "vscan-igw-delete"
    ec2 = ctx.client("ec2")
    net = _network(ctx, scenario, public=True)
    igw = net["igw"]

    def _default_route():
        routes = ec2.describe_route_tables(RouteTableIds=[net["rtb"]])["RouteTables"][0]["Routes"]
        return [(r.get("GatewayId"), r.get("State")) for r in routes
                if r.get("DestinationCidrBlock") == "0.0.0.0/0"]

    assert _default_route() == [(igw, "active")], (
        f"positive control: the public route must start active, got {_default_route()!r}"
    )

    code = message = None
    try:
        ec2.delete_internet_gateway(InternetGatewayId=igw)
    except ClientError as exc:
        code = _code(exc)
        message = exc.response.get("Error", {}).get("Message")
    assert (code, message) == (
        "DependencyViolation", f"The internetGateway '{igw}' has dependencies and cannot be deleted."
    ), f"deleting the attached gateway {igw!r} must be refused with that exact error, got {(code, message)!r}"

    still = ec2.describe_internet_gateways(InternetGatewayIds=[igw])["InternetGateways"][0]
    assert [(a["VpcId"], a["State"]) for a in still["Attachments"]] == [(net["vpc"], "available")], (
        f"the refused delete must leave the attachment intact, got {still['Attachments']!r}"
    )
    assert _default_route() == [(igw, "active")], (
        f"the refused delete must leave the subnet's default route active too, got {_default_route()!r}"
    )

    ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=net["vpc"])
    ec2.delete_internet_gateway(InternetGatewayId=igw)
    gone_code = gone_message = None
    try:
        ec2.describe_internet_gateways(InternetGatewayIds=[igw])
    except ClientError as exc:
        gone_code = _code(exc)
        gone_message = exc.response.get("Error", {}).get("Message")
    assert (gone_code, gone_message) == (
        "InvalidInternetGatewayID.NotFound", f"The internetGateway ID '{igw}' does not exist"
    ), f"after detach + delete, {igw!r} must not describe; got {(gone_code, gone_message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
