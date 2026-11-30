"""vscan-prefix-list-ssh-ingress-round-trips-as-a-prefix-list-reference."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-prefix-list-ssh-ingress-round-trips-as-a-prefix-list-reference"
GROUP = "security-group"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"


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


_RULE_DESCRIPTION = "Allow SSH from the managed network prefix list"


def _prefix_list(ctx, scenario):
    ec2 = ctx.client("ec2")
    pl = ec2.create_managed_prefix_list(
        PrefixListName=ctx.unique_name("sim2real-vscan-"), AddressFamily="IPv4", MaxEntries=2,
        Entries=[{"Cidr": "203.0.113.0/24", "Description": "documentation range"}],
        TagSpecifications=[{"ResourceType": "prefix-list",
                            "Tags": [{"Key": "sim2real", "Value": scenario}]}],
    )["PrefixList"]["PrefixListId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_managed_prefix_list(PrefixListId=pl),
                                              gone=("InvalidPrefixListID.NotFound",),
                                              busy=("DependencyViolation", "IncorrectState",
                                                    "PrefixListVersionMismatch")))
    _poll(lambda: ec2.describe_managed_prefix_lists(PrefixListIds=[pl])["PrefixLists"][0]["State"],
          lambda s: s == "create-complete", timeout_s=120, interval_s=2.0,
          what=f"prefix list {pl} create-complete")
    return pl


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tcp/22 ingress rule whose peer is a managed prefix list round-trips, across DescribeSecurityGroups,
    the prefix-list-id group filter and DescribeSecurityGroupRules, as a PrefixListIds entry with its
    description and no CIDR, with empty IpRanges/Ipv6Ranges/UserIdGroupPairs and an untouched default egress.
    """
    scenario = "vscan-prefix-list-rule"
    ec2 = ctx.client("ec2")
    net = _network(ctx, scenario, public=False)
    pl = _prefix_list(ctx, scenario)
    ec2.authorize_security_group_ingress(GroupId=net["sg"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "PrefixListIds": [{"PrefixListId": pl, "Description": _RULE_DESCRIPTION}]}])

    group = ec2.describe_security_groups(GroupIds=[net["sg"]])["SecurityGroups"][0]
    assert len(group["IpPermissions"]) == 1, f"expected one ingress rule, got {group['IpPermissions']!r}"
    perm = group["IpPermissions"][0]
    assert (perm["IpProtocol"], perm.get("FromPort"), perm.get("ToPort")) == ("tcp", 22, 22), (
        f"the rule must be tcp/22, got {perm!r}"
    )
    assert perm["PrefixListIds"] == [{"PrefixListId": pl, "Description": _RULE_DESCRIPTION}], (
        f"the peer must round-trip as the prefix list with its description, got "
        f"{perm['PrefixListIds']!r}"
    )
    assert (perm["IpRanges"], perm["Ipv6Ranges"], perm["UserIdGroupPairs"]) == ([], [], []), (
        f"a prefix-list peer must not be flattened into CIDRs or group pairs: {perm!r}"
    )
    egress = [(e["IpProtocol"], [r["CidrIp"] for r in e["IpRanges"]]) for e in group["IpPermissionsEgress"]]
    assert egress == [("-1", ["0.0.0.0/0"])], f"default egress must be allow-all, got {egress!r}"

    selected = [g["GroupId"] for g in ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [net["vpc"]]},
        {"Name": "ip-permission.prefix-list-id", "Values": [pl]}])["SecurityGroups"]]
    assert selected == [net["sg"]], (
        f"ip-permission.prefix-list-id={pl} must select exactly {net['sg']!r}, got {selected!r}"
    )

    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [net["sg"]]}])["SecurityGroupRules"]
    ingress = [r for r in rules if not r["IsEgress"]]
    assert len(ingress) == 1, f"expected one ingress rule record, got {ingress!r}"
    r = ingress[0]
    assert (r.get("PrefixListId"), r.get("FromPort"), r.get("ToPort"), r.get("Description")) == (
        pl, 22, 22, _RULE_DESCRIPTION), f"the rule record disagrees with the group view: {r!r}"
    assert "CidrIpv4" not in r and "CidrIpv6" not in r, f"a prefix-list rule carries a CIDR: {r!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
