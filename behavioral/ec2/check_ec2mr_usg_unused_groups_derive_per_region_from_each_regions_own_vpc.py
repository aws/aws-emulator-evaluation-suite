"""ec2mr-usg-unused-groups-derive-per-region-from-each-regions-own-vpc."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-usg-unused-groups-derive-per-region-from-each-regions-own-vpc"
GROUP = "unused-security-groups"
SERVICES = ["ec2"]

# region-pinned: the scenario's three Regions; the claim is that the unused-group derivation is
# attributed per Region, so each Region is named rather than derived from the target.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In each Region a vpc-id filter naming all three VPCs returns only that Region's default,
    attached and unattached groups, and the groups no interface holds are exactly its default and
    unattached ones: six unused across three Regions, three of them named default.
    """
    tok = ctx.unique_name("sim2real-ec2mr-usg-pr-")
    vpc, attached, unattached, eni = {}, {}, {}, {}
    for n, region in enumerate(_REGIONS):
        vpc[region] = _vpc(ctx, _ec2(ctx, region), f"10.12{n}.0.0/16", tok)
        subnet = _subnet(ctx, _ec2(ctx, region), vpc[region], f"10.12{n}.1.0/28", tok)
        attached[region] = _sg(ctx, _ec2(ctx, region), vpc[region], tok, "attached")
        unattached[region] = _sg(ctx, _ec2(ctx, region), vpc[region], tok, "unattached")
        eni[region] = _eni(ctx, _ec2(ctx, region), subnet, attached[region], tok)

    every_vpc = [{"Name": "vpc-id", "Values": [vpc[r] for r in _REGIONS]}]
    unused = {}
    for region in _REGIONS:
        default = _ec2(ctx, region).describe_security_groups(Filters=[
            {"Name": "vpc-id", "Values": [vpc[region]]},
            {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
        assert len(default) == 1, f"{vpc[region]} in {region} has default groups {default!r}"
        default_id = default[0]["GroupId"]

        want = {default_id, attached[region], unattached[region]}
        groups = {g["GroupId"]: g for g in _poll(
            ctx, lambda r=region: _paged(
                _ec2(ctx, r).get_paginator("describe_security_groups"), "SecurityGroups",
                every_vpc),
            lambda got, want=want: want <= {g["GroupId"] for g in got},
            cap_s=120.0, what=f"the {region} groups under the vpc-id filter")}
        assert set(groups) == want, (
            f"the vpc-id filter naming all three VPCs returns groups {sorted(groups)!r} in "
            f"{region}; only its own {sorted(want)!r} live there"
        )
        assert {g["VpcId"] for g in groups.values()} == {vpc[region]}, (
            f"{region}'s groups name VPCs {sorted({g['VpcId'] for g in groups.values()})!r}"
        )
        interfaces = _poll(
            ctx, lambda r=region: _paged(
                _ec2(ctx, r).get_paginator("describe_network_interfaces"), "NetworkInterfaces",
                every_vpc),
            lambda got, want=eni[region]: want in {n["NetworkInterfaceId"] for n in got},
            cap_s=120.0, what=f"the {region} interface under the vpc-id filter")
        assert {n["NetworkInterfaceId"] for n in interfaces} == {eni[region]}, (
            f"the vpc-id filter naming all three VPCs returns interfaces "
            f"{sorted(n['NetworkInterfaceId'] for n in interfaces)!r} in {region}"
        )
        used = {g["GroupId"] for n in interfaces for g in n["Groups"]}
        assert used == {attached[region]}, f"{region}'s interface holds groups {sorted(used)!r}"
        unused[region] = {gid: groups[gid]["GroupName"] for gid in groups if gid not in used}
        assert set(unused[region]) == {default_id, unattached[region]}, (
            f"{region} derives unused groups {sorted(unused[region])!r}, expected its default "
            f"{default_id!r} and unattached {unattached[region]!r}"
        )

    union = {gid: name for found in unused.values() for gid, name in found.items()}
    assert len(union) == 6, f"the all-Regions unused set is {union!r}, expected six groups"
    assert sorted(union.values()).count("default") == 3, (
        f"the all-Regions unused set names {sorted(union.values())!r}; one default per Region"
    )


def _ec2(ctx, region: str):
    """The EC2 client for one named Region."""
    return ctx.client("ec2", region=region)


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


def _eni(ctx, ec2, subnet: str, group: str, tok: str) -> str:
    """A tagged, unattached interface holding `group`, its delete registered straight after."""
    eni = _created(lambda: ec2.create_network_interface(
        SubnetId=subnet, Groups=[group], Description=f"sim2real {tok}",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": _tags(tok)}],
    ))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
        "InvalidNetworkInterfaceID.NotFound", f"interface {eni}"))
    return eni


def _paged(paginator, key: str, filters: list[dict]) -> list[dict]:
    """Every item of a filtered read, across every page."""
    return [item for page in paginator.paginate(Filters=filters) for item in page[key]]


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
