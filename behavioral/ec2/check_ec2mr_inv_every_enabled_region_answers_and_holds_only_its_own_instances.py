"""ec2mr-inv-every-enabled-region-answers-and-holds-only-its-own-instances."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv-every-enabled-region-answers-and-holds-only-its-own-instances"
GROUP = "cross-region-inventory"
SERVICES = ["ec2"]

# region-pinned: two of the scenario's Regions hold the instances; the sweep itself covers every
# Region DescribeRegions enables.
_LAUNCH = ("us-east-1", "us-west-2")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")


def run(ctx) -> None:
    """An unfiltered, paginated DescribeInstances answers in every Region DescribeRegions enables,
    and each of the check's instances appears only in the Region it was launched in.
    """
    tok = ctx.unique_name("sim2real-ec2mr-inv-sweep-")
    inst = {}
    for n, region in enumerate(_LAUNCH):
        vpc = _vpc(ctx, _ec2(ctx, region), f"10.10{n}.0.0/16", tok)
        subnet = _subnet(ctx, _ec2(ctx, region), vpc, f"10.10{n}.1.0/24", tok)
        inst[region] = _launch(ctx, _ec2(ctx, region), _nic(subnet), tok)
    own_tag = [{"Name": "tag:Name", "Values": [tok]}]
    for region in _LAUNCH:
        e = _ec2(ctx, region)
        _poll(ctx, lambda e=e: _instances(e, own_tag),
              lambda got, want=inst[region]: [i["InstanceId"] for i in got] == [want],
              cap_s=120.0, what=f"the {region} instance under its own tag")

    enabled = {region: sorted(r["RegionName"]
                              for r in _ec2(ctx, region).describe_regions()["Regions"])
               for region in _LAUNCH}
    first, second = (enabled[r] for r in _LAUNCH)
    assert first == second, (
        f"DescribeRegions enables {first!r} through one endpoint and {second!r} through the other"
    )
    assert set(_LAUNCH) <= set(first), f"DescribeRegions omits a launch Region: {first!r}"

    seen, refused = {}, {}
    for region in first:
        try:
            seen[region] = {i["InstanceId"] for i in _instances(ctx.client("ec2", region=region))}
        except ClientError as exc:
            refused[region] = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert refused == {}, f"enabled Regions refused DescribeInstances: {refused!r}"

    placed = {iid: sorted(r for r, ids in seen.items() if iid in ids) for iid in inst.values()}
    assert placed == {inst[r]: [r] for r in _LAUNCH}, (
        f"the sweep finds the check's instances in {placed!r}; each lives only where it launched"
    )


def _ec2(ctx, region: str):
    """The EC2 client for one named Region."""
    return ctx.client("ec2", region=region)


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
