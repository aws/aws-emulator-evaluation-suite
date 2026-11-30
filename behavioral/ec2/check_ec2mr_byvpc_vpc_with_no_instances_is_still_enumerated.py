"""ec2mr-byvpc-vpc-with-no-instances-is-still-enumerated."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-vpc-with-no-instances-is-still-enumerated"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An empty VPC is an empty group, not a missing one — and it fills when an instance arrives.

    DescribeVpcs enumerates it even though the instance-derived VPC set does not, so a grouping
    built only from instances would silently drop it.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    full = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    empty = _estate(ctx, tag, "10.65.0.0/16", "10.65.1.0/28")
    ec2 = ctx.client("ec2")
    iid = _launch(ctx, full, tag)[0]

    seen = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [full["vpc"]]}])),
        lambda ids: ids == [iid], timeout_s=180.0,
        description=f"{iid} appears in the enumeration of {full['vpc']}")
    assert seen == [iid], (
        f"{full['vpc']} should hold exactly {iid!r}; the enumeration reports {seen!r}"
    )

    both = {v["VpcId"] for v in ec2.describe_vpcs(
        VpcIds=[full["vpc"], empty["vpc"]])["Vpcs"]}
    assert both == {full["vpc"], empty["vpc"]}, (
        f"DescribeVpcs must enumerate both VPCs regardless of what they contain; it returned "
        f"{sorted(both)!r}"
    )

    empty_group = _all_instances(ec2, [{"Name": "vpc-id", "Values": [empty["vpc"]]}])
    assert empty_group == [], (
        f"{empty['vpc']} holds no instances, so its group is empty; the enumeration returned "
        f"{[i['InstanceId'] for i in empty_group]!r}"
    )
    derived = {i["VpcId"] for i in _all_instances(ec2) if i["InstanceId"] == iid}
    assert derived == {full["vpc"]}, (
        f"the VPC set derived from instances alone should be {{{full['vpc']!r}}}; it is {derived!r}"
    )
    assert empty["vpc"] not in derived, (
        f"{empty['vpc']} cannot be derived from the instance list — which is exactly why a grouping "
        f"built only from instances DROPS it, and why DescribeVpcs is part of the derivation"
    )

    # Repair the one thing that made the group empty and require it to fill. Without this step a
    # broken filter, a typo'd VPC ID or an emulator that returns nothing for everything also "passes".
    later = _launch(ctx, empty, tag)[0]
    filled = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [empty["vpc"]]}])),
        lambda ids: ids == [later], timeout_s=180.0,
        description=f"{later} appears in the previously empty {empty['vpc']}")
    assert filled == [later], (
        f"after launching {later!r} into {empty['vpc']} its group must hold exactly that instance; "
        f"it holds {filled!r}"
    )
    still = sorted(i["InstanceId"] for i in _all_instances(
        ec2, [{"Name": "vpc-id", "Values": [full["vpc"]]}]))
    assert still == [iid], (
        f"the other VPC's group must be unaffected by the new launch; {full['vpc']} now holds "
        f"{still!r}"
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

    Both reads are needed: describe_instance_type_offerings never reports zone state, and
    describe_availability_zones says nothing about instance types. AZ names are per-account aliases
    for different physical zones, and not every zone offers every instance type.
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
    """The newest available Amazon-owned AL2023 x86_64 image in this client's region.

    Read out of EC2 rather than the SSM public parameter so the check depends on one service, and
    derived rather than pinned because an AMI id is region-scoped and rotates.
    """
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in region {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]

_NOT_FOUND = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
              "sg": "InvalidGroup.NotFound", "eni": "InvalidNetworkInterfaceID.NotFound"}


def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; raises on any other failure.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    deadline = time.monotonic() + 150.0
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == _NOT_FOUND[kind]:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(5)

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str, *, region: str | None = None) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2", region=region)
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
            "sg": sg, "az": az, "cidr": sub_cidr, "region": region}

def _launch(ctx, est: dict, tag: str, count: int = 1) -> list[str]:
    """Launch `count` t3.micro instances into the estate, cleanup registered before we assert.

    The terminate-and-wait is registered immediately: a subnet cannot be deleted while an instance
    still holds an interface in it, so the wait is part of the teardown rather than an optimisation.
    """
    ec2 = ctx.client("ec2", region=est["region"])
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
    """Terminate and poll to `terminated`; raises if it never converges."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        time.sleep(5)
    raise AssertionError(f"{ids!r} did not reach terminated within 600s")

def _all_instances(ec2, filters=None) -> list[dict]:
    """Every instance in the region, PAGINATED.

    Other instances in the region can push a resource off page one, and a server-side filter
    narrows a page without bounding it.
    """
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
