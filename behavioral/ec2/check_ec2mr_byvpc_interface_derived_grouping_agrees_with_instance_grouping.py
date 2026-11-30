"""ec2mr-byvpc-interface-derived-grouping-agrees-with-instance-grouping."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-interface-derived-grouping-agrees-with-instance-grouping"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Grouping via DescribeNetworkInterfaces reproduces the grouping via DescribeInstances, and an
    unattached interface in the same VPC must NOT contribute an instance to either grouping.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    est = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    ec2 = ctx.client("ec2")
    ids = sorted(_launch(ctx, est, tag, count=2))

    from_instances = _poll_until(
        lambda: _group_by_vpc([i for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]}]) if i["InstanceId"] in set(ids)]),
        lambda g: g.get(est["vpc"]) == ids, timeout_s=180.0,
        description=f"both instances group under {est['vpc']}")
    assert from_instances == {est["vpc"]: ids}, (
        f"the instance route should group {ids!r} under {est['vpc']!r}; it produced "
        f"{from_instances!r}"
    )

    # An unattached interface in the same VPC: it belongs to the VPC but to no instance.
    loose = ec2.create_network_interface(
        SubnetId=est["subnet"], Groups=[est["sg"]],
        Description=f"{tag} unattached")["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "eni", loose))

    enis = _all_enis(ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]}])
    assert len(enis) == 3, (
        f"the VPC holds two instance interfaces plus one unattached one; DescribeNetworkInterfaces "
        f"returned {[e['NetworkInterfaceId'] for e in enis]!r}"
    )
    from_enis = {}
    for e in enis:
        attached = (e.get("Attachment") or {}).get("InstanceId")
        if attached:
            from_enis.setdefault(e["VpcId"], set()).add(attached)
    grouped = {k: sorted(v) for k, v in from_enis.items()}
    assert grouped == from_instances, (
        f"the interface route grouped {grouped!r} while the instance route grouped "
        f"{from_instances!r}"
    )
    assert loose not in {e["NetworkInterfaceId"] for e in enis
                         if (e.get("Attachment") or {}).get("InstanceId")}, (
        f"the unattached interface {loose} must contribute no instance to any group"
    )
    unattached = [e for e in enis if e["NetworkInterfaceId"] == loose]
    assert len(unattached) == 1 and unattached[0]["Status"] == "available", (
        f"the unattached interface must still be enumerated by the VPC, with status 'available'; "
        f"got {[(e['NetworkInterfaceId'], e['Status']) for e in unattached]!r}"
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

def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains; a real failure raises.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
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
            if "NotFound" in code:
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
    """Terminate and poll to `terminated`, raising if it never gets there."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{ids!r} did not reach terminated within 600s")
        time.sleep(5)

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

def _all_enis(ec2, filters) -> list[dict]:
    """Every matching network interface, paginated."""
    out: list[dict] = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(Filters=filters):
        out.extend(page["NetworkInterfaces"])
    return out

def _group_by_vpc(instances: list) -> dict:
    """{vpc_id: sorted instance ids} — the grouping the task's question asks for.

    Built from a list of instances that has ALREADY been flattened across reservations, because the
    reservation layer is not a grouping key.
    """
    out: dict = {}
    for i in instances:
        out.setdefault(i["VpcId"], []).append(i["InstanceId"])
    return {k: sorted(v) for k, v in out.items()}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
