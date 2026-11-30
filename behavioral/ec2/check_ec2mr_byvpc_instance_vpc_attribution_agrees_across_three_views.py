"""ec2mr-byvpc-instance-vpc-attribution-agrees-across-three-views."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-instance-vpc-attribution-agrees-across-three-views"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance's VPC attribution agrees at the instance, its interface, and the interface API.

    A target that populates the VPC ID at one of the three but blanks it at another produces a
    group keyed on an empty string, which reads as a VPC with no ID rather than as an error.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    est = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    ec2 = ctx.client("ec2")
    iid = _launch(ctx, est, tag)[0]

    inst = _poll_until(lambda: _one(ec2, iid), lambda i: i["NetworkInterfaces"],
                       timeout_s=180.0, description=f"{iid} reports its interface")
    assert inst["VpcId"] == est["vpc"], (
        f"{iid} was launched into subnet {est['subnet']} of {est['vpc']} and must report that VPC; "
        f"it reports {inst.get('VpcId')!r}"
    )
    assert inst["SubnetId"] == est["subnet"], (
        f"{iid} must report subnet {est['subnet']!r}; it reports {inst.get('SubnetId')!r}"
    )
    assert len(inst["NetworkInterfaces"]) == 1, (
        f"{iid} was launched with one interface; it reports "
        f"{[n['NetworkInterfaceId'] for n in inst['NetworkInterfaces']]!r}"
    )
    nic = inst["NetworkInterfaces"][0]
    assert nic["VpcId"] == inst["VpcId"], (
        f"the instance's embedded interface reports VPC {nic.get('VpcId')!r} while the instance "
        f"reports {inst['VpcId']!r} — one grouping key, two answers"
    )
    assert nic["SubnetId"] == inst["SubnetId"], (
        f"the embedded interface reports subnet {nic.get('SubnetId')!r} against the instance's "
        f"{inst['SubnetId']!r}"
    )

    eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[nic["NetworkInterfaceId"]])["NetworkInterfaces"][0]
    assert eni["VpcId"] == est["vpc"], (
        f"DescribeNetworkInterfaces reports VPC {eni.get('VpcId')!r} for "
        f"{nic['NetworkInterfaceId']}, expected {est['vpc']!r}"
    )
    assert eni["SubnetId"] == est["subnet"], (
        f"DescribeNetworkInterfaces reports subnet {eni.get('SubnetId')!r}, expected "
        f"{est['subnet']!r}"
    )
    assert eni["Attachment"]["InstanceId"] == iid, (
        f"the interface must name {iid!r} as its attachment; it names "
        f"{eni['Attachment'].get('InstanceId')!r}"
    )
    # And the subnet itself agrees about the VPC, which closes the chain instance -> subnet -> VPC.
    sub = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"][0]
    assert sub["VpcId"] == est["vpc"], (
        f"subnet {est['subnet']} reports VPC {sub['VpcId']!r}, expected {est['vpc']!r} — the "
        f"attribution chain the grouping walks is broken at its root"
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
    """Delete one network resource, retrying while a dependency drains; raises if it never clears.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    from botocore.exceptions import ClientError

    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    not_found = {"vpc": "InvalidVpcID.NotFound", "subnet": "InvalidSubnetID.NotFound",
                 "sg": "InvalidGroup.NotFound", "eni": "InvalidNetworkInterfaceID.NotFound"}[kind]
    deadline = time.monotonic() + 150
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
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
    """Terminate and poll to `terminated`; raises if a delete fails or never converges."""
    from botocore.exceptions import ClientError

    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    deadline = time.monotonic() + 600
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=ids)["Reservations"] for i in r["Instances"]]
        if all(s == "terminated" for s in states):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{ids!r} did not reach terminated within 600s: {states!r}")
        time.sleep(5)

def _one(ec2, iid: str) -> dict:
    """The one instance with this ID, in THIS client's region.

    * A BOUNDED retry on InvalidInstanceID.NotFound: DescribeInstances can briefly fail to resolve
      an ID RunInstances just returned; the window is bounded so an absent instance still fails.
    * The cardinality check: DescribeInstances nests instances under reservations, so exactly one
      reservation holding exactly one instance is required for one ID.
    """
    from botocore.exceptions import ClientError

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
