"""ssh-reachability-derivation-selects-only-the-running-public-open-22-instance."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ssh-reachability-derivation-selects-only-the-running-public-open-22-instance"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

#: Stopping an instance to falsify the state conjunct. Declared above 300 s so the suite's wrapper is
#: lifted by `behavioral_validate._suite_has_slow_checks` rather than by any env flag.
_STOP_DEADLINE_S = 600

#: The dedicated VPC's own CIDR, used both to create it and to scope the VPC-only SSH rule.
_VPC_CIDR = "10.91.0.0/16"

#: The outside source the "open" rule names: a documentation range, so no instance is internet-open.
_OUTSIDE_CIDR = "203.0.113.0/24"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The three-way "SSH-reachable from the internet" predicate — running AND a public IP AND
    membership in a group allowing tcp/22 from an outside range — selects exactly one of three instances
    built to fail one conjunct each, and selects none once that instance is stopped."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ec2, "t3.micro")
    vpc_id, subnet = _network(ctx, ec2, az)

    open_sg = _group(ctx, ec2, vpc_id, "openssh", "ssh from an outside range")
    vpc_sg = _group(ctx, ec2, vpc_id, "vpcssh", "ssh from the vpc cidr only")
    ec2.authorize_security_group_ingress(GroupId=open_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        # The group open to the outside range is the positive case the "world-open" predicate
        # must select; the VPC-CIDR group below is its negative control.
        "IpRanges": [{"CidrIp": _OUTSIDE_CIDR, "Description": "Allow SSH from an outside range"}]}])
    ec2.authorize_security_group_ingress(GroupId=vpc_sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": _VPC_CIDR, "Description": "Allow SSH from VPC CIDR"}]}])

    reachable = _launch(ctx, ec2, subnet, [open_sg], public=True)
    vpc_only = _launch(ctx, ec2, subnet, [vpc_sg], public=True)
    private = _launch(ctx, ec2, subnet, [open_sg], public=False)
    fleet = [reachable, vpc_only, private]
    assert len(set(fleet)) == 3, f"the three launches must be distinct instances; got {fleet!r}"

    # Cardinality FIRST: an empty fleet would make the selection below vacuous.
    described = _instances(ec2, fleet)
    assert sorted(described) == sorted(fleet), (
        f"all three instances must be describable before the predicate is evaluated; got "
        f"{sorted(described)!r}"
    )

    # Each conjunct fails on exactly the instance it was built to fail on.
    assert described[private].get("PublicIpAddress") is None, (
        f"the private instance was launched with AssociatePublicIpAddress false, so it must carry "
        f"no public address; got {described[private].get('PublicIpAddress')!r}"
    )
    assert described[reachable].get("PublicIpAddress"), (
        f"the reachable instance must carry a public address; got "
        f"{described[reachable].get('PublicIpAddress')!r}"
    )
    assert described[vpc_only].get("PublicIpAddress"), (
        f"the VPC-scoped instance must ALSO carry a public address — it fails on the group, not on "
        f"the address, which is precisely the customer's confusion; got "
        f"{described[vpc_only].get('PublicIpAddress')!r}"
    )

    world_open = _groups_open_to_world(ec2, [open_sg, vpc_sg])
    assert world_open == {open_sg}, (
        f"only the group whose rule names {_OUTSIDE_CIDR} may qualify; the ip-permission filter matched "
        f"{sorted(world_open)!r}"
    )

    selected = _reachable_from_internet(ec2, fleet, world_open)
    assert selected == [reachable], (
        f"the composed predicate must select exactly the running, publicly-addressed instance in a "
        f"world-open group ({reachable!r}); it selected {selected!r}"
    )

    # Falsify the state conjunct: stop the one instance that qualified and the answer becomes empty.
    ec2.stop_instances(InstanceIds=[reachable])
    stopped = _poll(lambda: _instances(ec2, [reachable])[reachable]["State"]["Name"],
                    lambda s: s == "stopped", timeout_s=float(_STOP_DEADLINE_S),
                    description=f"instance {reachable} reached the terminal state 'stopped'")
    assert stopped == "stopped", f"the instance must reach 'stopped'; it is {stopped!r}"
    after_stop = _reachable_from_internet(ec2, fleet, _groups_open_to_world(ec2, [open_sg, vpc_sg]))
    assert after_stop == [], (
        f"a stopped instance is not SSH-reachable however open its group is, so the predicate must "
        f"select nothing; it selected {after_stop!r}"
    )
    assert _instances(ec2, [reachable])[reachable].get("PublicIpAddress") is None, (
        f"stopping an instance RELEASES its public address — an emulator that keeps it would make "
        f"the second conjunct pass on a machine that cannot be reached; got "
        f"{_instances(ec2, [reachable])[reachable].get('PublicIpAddress')!r}"
    )


# ===== helpers =====
def _reachable_from_internet(ec2, ids: list[str], world_open: set[str]) -> list[str]:
    """The derivation the question demands: running AND a public IP AND a world-open :22 group."""
    found = _instances(ec2, ids)
    return sorted(
        iid for iid, inst in found.items()
        if inst["State"]["Name"] == "running"
        and inst.get("PublicIpAddress")
        and world_open & {g["GroupId"] for g in inst["SecurityGroups"]}
    )


def _groups_open_to_world(ec2, group_ids: list[str]) -> set[str]:
    """Server-side: the groups among *group_ids* allowing tcp/22 from the outside range."""
    out: set[str] = set()
    for page in ec2.get_paginator("describe_security_groups").paginate(
            GroupIds=group_ids,
            Filters=[{"Name": "ip-permission.cidr", "Values": [_OUTSIDE_CIDR]},
                     {"Name": "ip-permission.from-port", "Values": ["22"]},
                     {"Name": "ip-permission.to-port", "Values": ["22"]},
                     {"Name": "ip-permission.protocol", "Values": ["tcp"]}]):
        out.update(g["GroupId"] for g in page["SecurityGroups"])
    return out


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _usable_az(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _delete_with_retry(fn, *, not_found: tuple[str, ...] = (), busy: tuple[str, ...] = (),
                       attempts: int = 20, delay: float = 5.0):
    """Delete, returning on *not_found* and retrying *busy* within budget; everything else raises."""
    from botocore.exceptions import ClientError

    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return None
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _network(ctx, ec2, az: str) -> tuple[str, str]:
    """A dedicated VPC with one public subnet attached to an internet gateway, built rather than
    adopted so the check owns and tears down everything it needs."""
    tag = [{"Key": "sim2real", "Value": "reference-architectures"}]
    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                              not_found=("InvalidVpcID.NotFound",)))

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]

    def _drop_igw() -> None:
        _delete_with_retry(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            not_found=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
                       "InvalidVpcID.NotFound"))
        _delete_with_retry(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                           not_found=("InvalidInternetGatewayID.NotFound",))

    ctx.on_cleanup(_drop_igw)
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)

    rtb_id = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.91.1.0/24", AvailabilityZone=az,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                              not_found=("InvalidSubnetID.NotFound",)))
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
    return vpc_id, subnet_id


def _group(ctx, ec2, vpc_id: str, kind: str, desc: str) -> str:
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-scn-{kind}-"),
        Description=f"sim2real reference-architectures {desc}", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=gid))
    return gid


def _al2023_ami(ctx) -> str:
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _launch(ctx, ec2, subnet: str, groups: list[str], *, public: bool) -> str:
    """One t3.micro. The public-address decision goes through NetworkInterfaces, because the subnet
    maps a public IP on launch and only the interface-level override can refuse it."""
    iid = ec2.run_instances(
        ImageId=_al2023_ami(ctx), InstanceType="t3.micro", MinCount=1, MaxCount=1,
        MetadataOptions={"HttpTokens": "required"},
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": groups,
                            "AssociatePublicIpAddress": public,
                            "DeleteOnTermination": True}],
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, [iid]))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    return iid


def _terminate(ctx, ids: list[str]) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=ids)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 300}
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


def _instances(ec2, ids: list[str]) -> dict[str, dict]:
    """PAGINATED, keyed by instance id."""
    out: dict[str, dict] = {}
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=ids):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                out[inst["InstanceId"]] = inst
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
