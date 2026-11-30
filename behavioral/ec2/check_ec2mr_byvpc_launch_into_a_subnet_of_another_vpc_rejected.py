"""ec2mr-byvpc-launch-into-a-subnet-of-another-vpc-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-launch-into-a-subnet-of-another-vpc-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A security group from one VPC and a subnet from another cannot be combined at launch.

    NEITHER of the two VPCs may gain an instance from the refused call, even though the same shape
    inside one VPC succeeds.
    """

    tag = ctx.unique_name("sim2real-ec2mr-byvpc-")
    a = _estate(ctx, tag, "10.64.0.0/16", "10.64.1.0/28")
    b = _estate(ctx, tag, "10.65.0.0/16", "10.65.1.0/28")
    ec2 = ctx.client("ec2")
    ami = _al2023_ami(ec2)

    # One of TWO groups is foreign: a valid, same-VPC group does not rescue a list that also
    # names one from another VPC — every entry in SecurityGroupIds must belong to the subnet's VPC.
    code, message = _error(lambda: ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
        SubnetId=b["subnet"], SecurityGroupIds=[b["sg"], a["sg"]],
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "Name", "Value": tag}]}]))
    assert code == "InvalidParameter", (
        f"launching into {b['subnet']} (in {b['vpc']}) with groups [{b['sg']}, {a['sg']}] — one "
        f"from {b['vpc']}, one from {a['vpc']} — must fail InvalidParameter even though the first "
        f"group matches. Got {code!r}: {message!r}"
    )
    expected_message = f"Security group {a['sg']} and subnet {b['subnet']} belong to different networks."
    assert message == expected_message, (
        f"the message must name the specific foreign group out of the pair, not the matching one "
        f"or both; got {message!r}, expected {expected_message!r}"
    )

    for est in (a, b):
        left = _all_instances(ec2, [{"Name": "vpc-id", "Values": [est["vpc"]]}])
        assert left == [], (
            f"the refused launch must leave {est['vpc']} empty; it holds "
            f"{[i['InstanceId'] for i in left]!r}"
        )

    # Positive control: the same launch with the subnet and group from ONE VPC succeeds and lands in
    # that VPC's group, so the rejection is about the mismatch and not about RunInstances.
    iid = _launch(ctx, b, tag)[0]
    grouped = _poll_until(
        lambda: sorted(i["InstanceId"] for i in _all_instances(
            ec2, [{"Name": "vpc-id", "Values": [b["vpc"]]}])),
        lambda ids: ids == [iid], timeout_s=180.0,
        description=f"the control instance {iid} groups under {b['vpc']}")
    assert grouped == [iid], (
        f"the control launch should put {iid!r} in {b['vpc']}; the group holds {grouped!r}"
    )
    other = _all_instances(ec2, [{"Name": "vpc-id", "Values": [a["vpc"]]}])
    assert other == [], (
        f"the control launch must not appear in the other VPC; {a['vpc']} holds "
        f"{[i['InstanceId'] for i in other]!r}"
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

def _error(fn) -> tuple[str, str]:
    """The AWS error code and message fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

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

def _estate(ctx, tag: str, vpc_cidr: str, sub_cidr: str) -> dict:
    """A VPC, one subnet in a DERIVED availability zone, and one security group.

    Each cleanup is registered immediately after the create it undoes, so LIFO tears the estate down
    in reverse dependency order (security group, then subnet, then VPC) even if an assertion below
    fails.
    """
    ec2 = ctx.client("ec2")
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
    return {"vpc": vpc, "subnet": subnet["SubnetId"], "subnet_obj": subnet,
            "sg": sg, "az": az, "cidr": sub_cidr}

def _launch(ctx, est: dict, tag: str, count: int = 1) -> list[str]:
    """Launch `count` t3.micro instances into the estate, cleanup registered before we assert.

    The terminate-and-wait is registered immediately: a subnet cannot be deleted while an instance
    still holds an interface in it, so the wait is part of the teardown rather than an optimisation.
    """
    ec2 = ctx.client("ec2")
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
