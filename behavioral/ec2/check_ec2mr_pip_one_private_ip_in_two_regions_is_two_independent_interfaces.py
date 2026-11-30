"""ec2mr-pip-one-private-ip-in-two-regions-is-two-independent-interfaces."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pip-one-private-ip-in-two-regions-is-two-independent-interfaces"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]

# region-pinned: two of the scenario's Regions; the claim is that one CIDR and one private IP in
# both of them are two independent addresses.
_REGIONS = ("us-east-1", "us-west-2")
_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.1.0/24"
_IP = "10.73.1.10"


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")


def run(ctx) -> None:
    """Two Regions each accept a VPC with one CIDR and an instance at one private IP, so rows group
    by VpcId and not by CIDR; each primary interface is InvalidNetworkInterfaceID.NotFound from the
    other Region, whose private-ip-address and network-interface-id filters never return it.
    """
    tok = ctx.unique_name("sim2real-ec2mr-pip-xr-")
    vpc, inst = {}, {}
    for region in _REGIONS:
        vpc[region] = _vpc(ctx, _ec2(ctx, region), _VPC_CIDR, tok)
        subnet = _subnet(ctx, _ec2(ctx, region), vpc[region], _SUBNET_CIDR, tok)
        inst[region] = _launch(ctx, _ec2(ctx, region), _nic(subnet, private_ip=_IP), tok)

    rows, eni = {}, {}
    own_tag = [{"Name": "tag:Name", "Values": [tok]}]
    for region in _REGIONS:
        e = _ec2(ctx, region)
        found = _poll(ctx, lambda e=e: _instances(e, own_tag),
                      lambda got, want=inst[region]: [i["InstanceId"] for i in got] == [want],
                      cap_s=120.0, what=f"the {region} instance under its own tag")[0]
        rows[region] = (found["InstanceId"], found["PrivateIpAddress"], found["VpcId"])
        eni[region] = found["NetworkInterfaces"][0]["NetworkInterfaceId"]
        cidr = e.describe_vpcs(VpcIds=[vpc[region]])["Vpcs"][0]["CidrBlock"]
        assert cidr == _VPC_CIDR, f"{region} reports the VPC CIDR as {cidr!r}"
    assert rows == {r: (inst[r], _IP, vpc[r]) for r in _REGIONS}, (
        f"the (instance, private IP, VPC) rows are {rows!r}"
    )
    by_vpc = {vpc_id: iid for iid, _, vpc_id in rows.values()}
    assert len(by_vpc) == len(_REGIONS), (
        f"grouping by VpcId must give one group per Region; it gives {by_vpc!r}"
    )

    for region in _REGIONS:
        other = next(r for r in _REGIONS if r != region)
        e = _ec2(ctx, region)
        by_ip = {i["InstanceId"] for i in _instances(
            e, [{"Name": "private-ip-address", "Values": [_IP]}])}
        assert inst[region] in by_ip and inst[other] not in by_ip, (
            f"the private-ip-address filter in {region} returns {sorted(by_ip)!r}; it must hold "
            f"{inst[region]!r} and never the other Region's {inst[other]!r}"
        )

        own = e.describe_network_interfaces(
            NetworkInterfaceIds=[eni[region]])["NetworkInterfaces"]
        assert [(n["NetworkInterfaceId"], n["VpcId"], sorted(
            a["PrivateIpAddress"] for a in n["PrivateIpAddresses"])) for n in own] == [
            (eni[region], vpc[region], [_IP])], (
            f"{region} describes its own interface {eni[region]} as {own!r}"
        )
        code, message = _error(lambda e=e, x=eni[other]: e.describe_network_interfaces(
            NetworkInterfaceIds=[x]))
        assert (code, message) == ("InvalidNetworkInterfaceID.NotFound",
                                   f"The networkInterface ID '{eni[other]}' does not exist"), (
            f"DescribeNetworkInterfaces in {region} for the interface in {other} returned "
            f"{(code, message)!r}"
        )
        by_filter = e.describe_network_interfaces(Filters=[
            {"Name": "network-interface-id", "Values": [eni[other]]}])["NetworkInterfaces"]
        assert by_filter == [], (
            f"the network-interface-id filter in {region} for the interface in {other} returns "
            f"{by_filter!r}"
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it. It returned {result!r}")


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
