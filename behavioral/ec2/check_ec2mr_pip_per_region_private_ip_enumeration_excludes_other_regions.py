"""ec2mr-pip-per-region-private-ip-enumeration-excludes-other-regions."""

from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-pip-per-region-private-ip-enumeration-excludes-other-regions"
GROUP = "private-ip-inventory"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A private-ip-address filter match is scoped to the region it is queried against.

    Each instance's private IP sits inside its own region's subnet CIDR, and the identical filter
    value, answered correctly in its own region, matches nothing through another region's client.
    """

    tag = ctx.unique_name("sim2real-ec2mr-pip-")
    here = ctx.region
    # The claim is cross-region scoping of a filter value, which only means something between two
    # concrete, distinct regions.
    there = "us-east-1" if here != "us-east-1" else "us-west-2"
    assert here != there, f"the two regions under test must differ; both read {here!r}"

    a = _estate(ctx, tag, "10.61.0.0/16", "10.61.1.0/28")
    b = _estate(ctx, tag, "10.71.0.0/16", "10.71.1.0/28", region=there)
    ec2_a = ctx.client("ec2")
    ec2_b = ctx.client("ec2", region=there)
    ia = _launch(ctx, a, tag)[0]
    ib = _launch(ctx, b, tag)[0]

    inst_a = _poll_until(lambda: _one(ec2_a, ia), lambda i: i.get("PrivateIpAddress"),
                         timeout_s=180.0, description=f"{ia} reports a private address in {here}")
    inst_b = _poll_until(lambda: _one(ec2_b, ib), lambda i: i.get("PrivateIpAddress"),
                         timeout_s=180.0, description=f"{ib} reports a private address in {there}")
    ip_a, ip_b = inst_a["PrivateIpAddress"], inst_b["PrivateIpAddress"]

    # The addresses are drawn from each region's own subnet, so the two tables are not interchangeable.
    assert ipaddress.ip_address(ip_a) in ipaddress.ip_network(a["cidr"]), (
        f"{ia} in {here} has private IP {ip_a!r}, outside {a['cidr']}"
    )
    assert ipaddress.ip_address(ip_b) in ipaddress.ip_network(b["cidr"]), (
        f"{ib} in {there} has private IP {ip_b!r}, outside {b['cidr']}"
    )

    def _by_private_ip(ec2, ip: str) -> list[str]:
        return [i["InstanceId"] for i in
                _all_instances(ec2, [{"Name": "private-ip-address", "Values": [ip]}])]

    # Positive control: the filter matches the owning instance in its own region.
    assert _by_private_ip(ec2_a, ip_a) == [ia], (
        f"private-ip-address={ip_a!r} must match {ia!r} in {here}; it matched "
        f"{_by_private_ip(ec2_a, ip_a)!r}"
    )
    assert _by_private_ip(ec2_b, ip_b) == [ib], (
        f"private-ip-address={ip_b!r} must match {ib!r} in {there}; it matched "
        f"{_by_private_ip(ec2_b, ip_b)!r}"
    )

    # Break exactly one thing: query the SAME private IP value through the OTHER region's client.
    assert _by_private_ip(ec2_b, ip_a) == [], (
        f"{there} answered the private-ip-address filter for {ip_a!r}, which belongs to {ia!r} in "
        f"{here}; it matched {_by_private_ip(ec2_b, ip_a)!r} — a shared global store is the "
        f"failure this asserts against"
    )
    assert _by_private_ip(ec2_a, ip_b) == [], (
        f"{here} answered the private-ip-address filter for {ip_b!r}, which belongs to {ib!r} in "
        f"{there}; it matched {_by_private_ip(ec2_a, ip_b)!r}"
    )

    # Restore: the own-region filter still matches after the cross-region queries above.
    assert _by_private_ip(ec2_a, ip_a) == [ia], (
        f"{ia} no longer matches private-ip-address={ip_a!r} in {here} after the cross-region query"
    )
    assert _by_private_ip(ec2_b, ip_b) == [ib], (
        f"{ib} no longer matches private-ip-address={ip_b!r} in {there} after the cross-region query"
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
    """Delete one network resource, retrying while a dependency drains; raises if it never does.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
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
            if "NotFound" in code:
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
    """Terminate and poll to `terminated`; raises if it never gets there."""
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = time.monotonic() + 600
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{ids!r} did not reach terminated within 600s; last states {states!r}"
            )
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

def _one(ec2, iid: str) -> dict:
    """The one instance with this ID, in THIS client's region.

    * A BOUNDED retry on InvalidInstanceID.NotFound: DescribeInstances can briefly fail to resolve
      an ID RunInstances just returned; the window is bounded so an absent instance still fails.
    * The cardinality check: DescribeInstances nests instances under reservations, so exactly one
      reservation holding exactly one instance is required for one ID.
    """
    deadline = time.monotonic() + 60
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound"
                    or time.monotonic() >= deadline):
                raise
            time.sleep(2)
    flat = [i for r in res for i in r["Instances"]]
    assert len(flat) == 1, (
        f"DescribeInstances(InstanceIds=[{iid!r}]) must describe exactly one instance; it returned "
        f"{len(flat)} across {len(res)} reservation(s)"
    )
    return flat[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
