"""ec2mr-byvpc-launch-with-another-regions-subnet-or-security-group-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-launch-with-another-regions-subnet-or-security-group-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]

# region-pinned: two of the scenario's Regions; the claim is that a subnet or group id from one
# Region does not resolve in the other.
_HOME = "us-east-1"
_PEER = "us-west-2"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")


def run(ctx) -> None:
    """RunInstances in one Region with another Region's subnet fails InvalidSubnetID.NotFound, and
    with its own subnet but another Region's group fails InvalidGroup.NotFound; neither launches
    anything, and the same ids launch in their own Region.
    """
    tok = ctx.unique_name("sim2real-ec2mr-byvpc-xr-")
    vpc, subnet, sg = {}, {}, {}
    for n, region in enumerate((_HOME, _PEER)):
        vpc[region] = _vpc(ctx, _ec2(ctx, region), f"10.11{n}.0.0/16", tok)
        subnet[region] = _subnet(ctx, _ec2(ctx, region), vpc[region], f"10.11{n}.1.0/24", tok)
        sg[region] = _sg(ctx, _ec2(ctx, region), vpc[region], tok, "launch")
    ami = _ami(_ec2(ctx, _PEER))
    failed = f"{tok}-must-fail"

    control = _launch(ctx, _ec2(ctx, _PEER), _nic(subnet[_PEER], [sg[_PEER]]), tok, ami=ami)

    peer = _ec2(ctx, _PEER)
    code, message = _launch_error(ctx, peer, _nic(subnet[_HOME]), failed, ami)
    assert (code, message) == (
        "InvalidSubnetID.NotFound", f"The subnet ID '{subnet[_HOME]}' does not exist"), (
        f"RunInstances in the peer Region with the home subnet returned {(code, message)!r}"
    )
    code, message = _launch_error(ctx, peer, _nic(subnet[_PEER], [sg[_HOME]]), failed, ami)
    assert (code, message) == ("InvalidGroup.NotFound",
                   f"The security group '{sg[_HOME]}' does not exist in VPC '{vpc[_PEER]}'"), (
        f"RunInstances in the peer Region with its own subnet and the home group returned "
        f"{(code, message)!r}"
    )

    by_failed_tag = [{"Name": "tag:Name", "Values": [failed]}]
    for region in (_HOME, _PEER):
        leaked = [i["InstanceId"] for i in _instances(_ec2(ctx, region), by_failed_tag)]
        assert leaked == [], f"a refused launch left instances {leaked!r} in {region}"
    in_peer_vpc = _poll(
        ctx, lambda: _instances(_ec2(ctx, _PEER), [{"Name": "vpc-id", "Values": [vpc[_PEER]]}]),
        lambda got: [i["InstanceId"] for i in got] == [control], cap_s=120.0,
        what=f"the peer VPC holds only the control instance {control}")
    assert [i["InstanceId"] for i in in_peer_vpc] == [control], f"peer VPC: {in_peer_vpc!r}"

    home = _launch(ctx, _ec2(ctx, _HOME), _nic(subnet[_HOME], [sg[_HOME]]), tok)
    placed = _poll(
        ctx, lambda: _instances(_ec2(ctx, _HOME), [{"Name": "vpc-id", "Values": [vpc[_HOME]]}]),
        lambda got: [i["InstanceId"] for i in got] == [home], cap_s=120.0,
        what=f"the home VPC holds the instance {home} launched with its own subnet and group")[0]
    assert (placed["SubnetId"], [g["GroupId"] for g in placed["SecurityGroups"]]) == (
        subnet[_HOME], [sg[_HOME]]), (
        f"the home launch reports subnet {placed['SubnetId']!r} and groups "
        f"{placed['SecurityGroups']!r}"
    )


def _ec2(ctx, region: str):
    """The EC2 client for one named Region."""
    return ctx.client("ec2", region=region)


def _launch_error(ctx, ec2, nic: dict, tok: str, ami: str) -> tuple[str, str]:
    """The (code, message) a launch raises; a launch that succeeds is terminated, then fails."""
    try:
        resp = ec2.run_instances(
            ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, NetworkInterfaces=[nic],
            TagSpecifications=[{"ResourceType": "instance", "Tags": _tags(tok)}])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, ids))
    raise AssertionError(f"the launch succeeded with {ids!r}; real AWS rejects it")


def _tags(tok: str) -> list[dict]:
    return [{"Key": "Name", "Value": tok}, {"Key": "sim2real", "Value": CHECK}]


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, cap_s: float, interval_s: float = 3.0, what: str):
    """Poll probe() until predicate(result) holds; raises on timeout, never returns stale data."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            left = ctx.time_left()
            if left is not None and left <= 6.0:
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not met within {timeout_s:.0f}s. Last result: {last!r}")
        time.sleep(interval_s)


def _delete_retrying(delete, not_found: str, what: str, *, cap_s: float = 300.0) -> None:
    """Delete, retrying DependencyViolation while a dependent drains; raises on anything else.

    A teardown runs after the check's budget, so its deadline is its own.
    """
    deadline = time.monotonic() + cap_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str, tok: str) -> str:
    """A tagged VPC, its delete registered straight after the create."""
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _tags(tok)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_vpc(VpcId=vpc),
                                            "InvalidVpcID.NotFound", f"vpc {vpc}"))
    _poll(ctx, lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
          lambda s: s == "available", cap_s=120.0, what=f"vpc {vpc} available")
    return vpc


def _usable_az(ec2, want: str = "t3.micro") -> str:
    """The first available zone that offers `want`; zone names are per-account aliases."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone in {ec2.meta.region_name!r} offers {want!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, tok: str) -> str:
    """A tagged subnet in a zone offering t3.micro, its delete registered straight after."""
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=_usable_az(ec2),
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": _tags(tok)}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_subnet(SubnetId=subnet),
                                            "InvalidSubnetID.NotFound", f"subnet {subnet}"))
    return subnet


def _sg(ctx, ec2, vpc: str, tok: str, suffix: str) -> str:
    """A tagged security group in `vpc`, its delete registered straight after."""
    sg = ec2.create_security_group(
        GroupName=f"{tok}-{suffix}", Description=f"sim2real {suffix} group", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags(tok)}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_security_group(GroupId=sg),
                                            "InvalidGroup.NotFound", f"security group {sg}"))
    return sg


def _ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 image here; AMI ids are region-scoped and rotate."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _nic(subnet: str, groups=(), private_ip: str | None = None) -> dict:
    """The primary interface spec: no public IP, whatever the subnet maps on launch."""
    nic = {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
    if groups:
        nic["Groups"] = list(groups)
    if private_ip:
        nic["PrivateIpAddress"] = private_ip
    return nic


def _created(create, *, cap_s: float = 60.0):
    """create(), retried while a subnet or group made a moment ago still reads NotFound."""
    deadline = time.monotonic() + cap_s
    while True:
        try:
            return create()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidSubnetID.NotFound", "InvalidGroup.NotFound"):
                raise
            if time.monotonic() >= deadline:
                raise
        time.sleep(3.0)


def _launch(ctx, ec2, nic: dict, tok: str, *, ami: str | None = None) -> str:
    """One tagged t3.micro, its terminate-and-wait registered before anything can fail."""
    resp = _created(lambda: ec2.run_instances(
        ImageId=ami or _ami(ec2), InstanceType="t3.micro", MinCount=1, MaxCount=1,
        NetworkInterfaces=[nic],
        TagSpecifications=[{"ResourceType": "instance", "Tags": _tags(tok)}]))
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, ids))
    assert len(ids) == 1, f"RunInstances(MinCount=1, MaxCount=1) returned {ids!r}"
    return ids[0]


def _terminate_and_wait(ec2, ids: list[str], *, cap_s: float = 600.0) -> None:
    """Terminate and poll to terminated, so the subnet and groups can go; raises on failure."""
    deadline = time.monotonic() + cap_s
    gone_after = time.monotonic() + 60.0
    while True:
        try:
            ec2.terminate_instances(InstanceIds=ids)
            break
        except ClientError as exc:
            # A just-launched id can read NotFound for a moment; only a lasting NotFound is gone.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            if time.monotonic() >= gone_after:
                return
        time.sleep(5.0)
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{ids!r} still {states!r} after {cap_s:.0f}s")
        time.sleep(5.0)


def _instances(ec2, filters=None) -> list[dict]:
    """Every instance the read returns, flattened out of Reservations, across every page."""
    kwargs = {"Filters": filters} if filters else {}
    return [i for page in ec2.get_paginator("describe_instances").paginate(**kwargs)
            for r in page["Reservations"] for i in r["Instances"]]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
