"""ec2mr-byvpc-vpc-id-filter-agrees-with-client-side-grouping."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-vpc-id-filter-agrees-with-client-side-grouping"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Server-side vpc-id filtering and client-side grouping of one enumeration produce one answer.

    The two are independent code paths in an emulator — one implements the `vpc-id` filter, the
    other complete enumeration — and a two-value filter must return their union, not just the first.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    a = _network_estate(ctx)
    b = _estate(ctx, tag, "10.65.0.0/16", "10.65.1.0/28")
    ec2 = ctx.client("ec2")
    in_a = sorted(_launch(ctx, a, tag, count=2))
    in_b = sorted(_launch(ctx, b, tag, count=1))
    mine = set(in_a) | set(in_b)
    assert len(mine) == 3, f"expected 3 distinct instances, got {sorted(mine)!r}"

    # Client-side: ONE unfiltered enumeration, grouped in Python. Cardinality first.
    grouped = _poll_until(
        lambda: _group_by_vpc([i for i in _all_instances(ec2) if i["InstanceId"] in mine]),
        lambda g: sum(len(v) for v in g.values()) == 3, timeout_s=180.0,
        description="all 3 instances appear in one unfiltered enumeration")
    assert set(grouped) == {a["vpc"], b["vpc"]}, (
        f"grouping the enumeration must yield exactly the two VPCs "
        f"{sorted([a['vpc'], b['vpc']])!r}; it yielded {sorted(grouped)!r}"
    )
    assert grouped[a["vpc"]] == in_a, (
        f"{a['vpc']} should group {in_a!r}; the client-side grouping gave {grouped[a['vpc']]!r}"
    )
    assert grouped[b["vpc"]] == in_b, (
        f"{b['vpc']} should group {in_b!r}; the client-side grouping gave {grouped[b['vpc']]!r}"
    )

    # Server-side: one filtered call per VPC.
    server = {}
    for vpc in (a["vpc"], b["vpc"]):
        server[vpc] = sorted(i["InstanceId"] for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [vpc]}]) if i["InstanceId"] in mine)
    assert server == grouped, (
        f"the two routes disagree: the vpc-id filter gave {server!r} and grouping an unfiltered "
        f"enumeration gave {grouped!r}"
    )
    assert len(server[a["vpc"]]) == 2 and len(server[b["vpc"]]) == 1, (
        f"the group sizes are the claim: {a['vpc']} holds 2 and {b['vpc']} holds 1; the filter "
        f"reported {server!r}"
    )
    # A filter naming both VPCs at once must return the union, not the first match.
    both = sorted(i["InstanceId"] for i in _all_instances(
        ec2, [{"Name": "vpc-id", "Values": [a["vpc"], b["vpc"]]}]) if i["InstanceId"] in mine)
    assert both == sorted(mine), (
        f"a vpc-id filter with two values must return the union {sorted(mine)!r}; it returned "
        f"{both!r}"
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
    """Delete one network resource, retrying while a dependency drains.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    deadline = time.monotonic() + 150
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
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

def _network_estate(ctx) -> dict:
    """The run's network as the second VPC: a subnet in a zone offering t3.micro and its group.

    Every assertion counts only this check's own instances, so other tenants of it do not matter.
    """
    ec2 = ctx.client("ec2")
    network = ctx.network()
    usable = set(_usable_azs(ec2))
    subnets = [s for s in ec2.describe_subnets(SubnetIds=network.subnet_ids)["Subnets"]
               if s["AvailabilityZone"] in usable]
    assert subnets, f"no subnet of the run's network {network.vpc_id} is in a zone offering t3.micro"
    subnet = sorted(subnets, key=lambda s: s["SubnetId"])[0]
    return {"ec2": ec2, "vpc": network.vpc_id, "subnet": subnet["SubnetId"], "subnet_obj": subnet,
            "sg": network.security_group_id, "az": subnet["AvailabilityZone"],
            "cidr": subnet["CidrBlock"], "region": None}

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
    """Terminate and poll to `terminated`."""
    from botocore.exceptions import ClientError

    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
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
