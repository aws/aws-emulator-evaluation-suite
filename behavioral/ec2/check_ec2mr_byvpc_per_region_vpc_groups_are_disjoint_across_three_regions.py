"""ec2mr-byvpc-per-region-vpc-groups-are-disjoint-across-three-regions."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-per-region-vpc-groups-are-disjoint-across-three-regions"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Three regions produce three disjoint VPC groups, and the totals are the sum of the parts.

    Every assertion is per region, so a global store or a silently dropped region both fail.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    # The check's region plus two other commercial regions, sorted for a stable CIDR assignment.
    others = [r for r in ("us-east-1", "us-west-1", "us-west-2") if r != ctx.region][:2]
    regions = sorted([ctx.region, *others])

    est = {}
    inst = {}
    for n, region in enumerate(regions):
        est[region] = _estate(ctx, tag, f"10.7{n}.0.0/16", f"10.7{n}.1.0/28", region=region)
        inst[region] = _launch(ctx, est[region], tag)[0]

    groups = {}
    for region in regions:
        e = est[region]
        got = _poll_until(
            lambda e=e: sorted(i["InstanceId"] for i in _all_instances(
                e["ec2"], [{"Name": "vpc-id", "Values": [e["vpc"]]}])),
            lambda ids, m=inst[region]: ids == [m], timeout_s=240.0,
            description=f"{inst[region]} appears under {e['vpc']} in {region}")
        groups[region] = {e["vpc"]: got}
        assert got == [inst[region]], (
            f"in {region}, {e['vpc']} must group exactly {[inst[region]]!r}; it groups {got!r}"
        )

    vpc_ids = {region: est[region]["vpc"] for region in regions}
    assert len(set(vpc_ids.values())) == 3, (
        f"three regions must yield three distinct VPC ids; got {vpc_ids!r}"
    )
    # All three VPCs carry the same Name tag, so a region-scoped listing filtered on it returns
    # only that region's VPC, while a shared global store returns all three.
    for region in regions:
        seen = {v["VpcId"] for v in est[region]["ec2"].describe_vpcs(
            Filters=[{"Name": "tag:Name", "Values": [tag]}])["Vpcs"]}
        assert vpc_ids[region] in seen, (
            f"{region} must enumerate its own VPC {vpc_ids[region]!r}; DescribeVpcs returned "
            f"{sorted(seen)!r}"
        )
        foreign = {r: vpc_ids[r] for r in regions if r != region and vpc_ids[r] in seen}
        assert foreign == {}, (
            f"{region} enumerated VPCs belonging to other regions: {foreign!r} — DescribeVpcs is "
            f"region-scoped and a shared global store is the failure this asserts against"
        )
        others = [inst[r] for r in regions if r != region]
        here = {i["InstanceId"] for i in _all_instances(est[region]["ec2"])}
        crossed = [i for i in others if i in here]
        assert crossed == [], (
            f"{region} returned instances from other regions: {crossed!r}"
        )

    per_region = {region: sum(len(v) for v in groups[region].values()) for region in regions}
    assert per_region == {region: 1 for region in regions}, (
        f"each region holds exactly one of this check's instances; the per-region counts are "
        f"{per_region!r}"
    )
    assert sum(per_region.values()) == 3, (
        f"the three parts sum to 3; they sum to {sum(per_region.values())} ({per_region!r}) — a "
        f"region whose call was silently dropped shows up here and nowhere else"
    )
    shape = {r: sorted(groups[r]) for r in regions}
    assert all(len(groups[region]) == 1 for region in regions), (
        f"each region contributes exactly one VPC group; got {shape!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that actually offer `want`.

    Offerings never report zone state and AZ listings say nothing about instance types.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in region {ec2.meta.region_name!r} offers {want!r}; this region cannot "
        f"run the check"
    )
    return usable

def _al2023_ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 image here; AMI ids are region-scoped and rotate."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in region {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; raises on final failure.

    A subnet holding a live ENI, or a VPC holding a subnet, raises DependencyViolation.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    last = None
    for _ in range(30):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            if "NotFound" in str(exc):
                return
            time.sleep(5)
    raise RuntimeError(f"could not delete {kind} {ident}: {last}")

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a derived availability zone, and one security group.

    Each cleanup is registered right after its create, so LIFO tears down in dependency order.
    """
    ec2 = ctx.client("ec2", region=region) if region else ctx.client("ec2")
    tspec = [{"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": "ec2-multiregion"}]
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tspec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", vpc))
    az = _usable_azs(ec2)[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=sub_cidr, AvailabilityZone=az,
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": tspec}])["Subnet"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "subnet", subnet["SubnetId"]))
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-ec2mr-sg-"),
                                   Description=f"{tag} security group", VpcId=vpc)["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "sg", sg))
    return {"ec2": ec2, "vpc": vpc, "subnet": subnet["SubnetId"], "subnet_obj": subnet,
            "sg": sg, "az": az, "cidr": sub_cidr}

def _launch(ctx, est: dict, tag: str, count: int = 1) -> list[str]:
    """Launch `count` t3.micro instances into the estate, with terminate-and-wait registered first.

    A subnet cannot be deleted while an instance still holds an interface in it.
    """
    ec2 = est["ec2"]
    resp = ec2.run_instances(
        ImageId=_al2023_ami(ec2), InstanceType="t3.micro", MinCount=count, MaxCount=count,
        SubnetId=est["subnet"], SecurityGroupIds=[est["sg"]],
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "Name", "Value": tag}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}])
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, ids))
    assert len(ids) == count, f"asked RunInstances for {count} instances, got {ids!r}"
    return ids


def _terminate_and_wait(ec2, ids: list[str]) -> None:
    """Terminate and poll to `terminated`; raises on any failure other than NotFound."""
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("InvalidInstanceID.NotFound",):
            raise RuntimeError(f"could not terminate {ids!r}: {exc}") from exc
        return
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        try:
            states = [i["State"]["Name"] for r in ec2.describe_instances(
                InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidInstanceID.NotFound",):
                raise RuntimeError(f"could not read the state of {ids!r}: {exc}") from exc
            return
        if all(s == "terminated" for s in states):
            return
        time.sleep(5)
    raise RuntimeError(f"{ids!r} did not reach terminated within 600s")

def _all_instances(ec2, filters=None) -> list[dict]:
    """Every instance in the region, paginated: a filter narrows a page without bounding it."""
    assert ec2.can_paginate("describe_instances") is True, (
        f"describe_instances must be paginable before a walk means anything; can_paginate returned "
        f"{ec2.can_paginate('describe_instances')!r}"
    )
    out: list[dict] = []
    kwargs = {"Filters": filters} if filters else {}
    for page in ec2.get_paginator("describe_instances").paginate(**kwargs):
        for res in page["Reservations"]:
            out.extend(res["Instances"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
