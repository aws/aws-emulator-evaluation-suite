"""asgssh-asg-bound-raised-rejected-lowered-clamps-desired."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-asg-bound-raised-rejected-lowered-clamps-desired"
GROUP = "negative-boundary"
SERVICES = ["autoscaling", "ec2"]

_ASG_DRAIN_DEADLINE_S = 480.0


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Raising DesiredCapacity above the stored MaxSize is refused and leaves the group unchanged;
    lowering MaxSize alone below the stored DesiredCapacity is ACCEPTED and silently clamps
    DesiredCapacity down, as its own bookkeeping with no new scaling activity recorded for it.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnet, sg = _network(ctx, ec2)
    lt_id = _launch_template(ctx, ec2, _instance_data(_al2023_ami(ec2), subnet, sg))
    name = _asg(ctx, asg, lt_id, subnet, max_size=1)
    asg.suspend_processes(AutoScalingGroupName=name, ScalingProcesses=["Launch"])

    def sizes() -> tuple[int, int, int]:
        g = _group(asg, name)
        return g["MinSize"], g["MaxSize"], g["DesiredCapacity"]

    # Break exactly one thing: Desired above the stored Max.
    got = _error(lambda: asg.update_auto_scaling_group(AutoScalingGroupName=name, DesiredCapacity=2))
    assert got == ("ValidationError",
                    "Desired capacity:2 must be between the specified min size:0 and max "
                    "size:1"), f"DesiredCapacity=2 over MaxSize=1 was answered {got!r}"
    assert sizes() == (0, 1, 0), f"the refused update changed Min/Max/Desired; got {sizes()!r}"

    # Restore the one thing: raise MaxSize alone.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MaxSize=2)
    assert sizes() == (0, 2, 0), f"raising MaxSize alone read back {sizes()!r}"

    # The identical call now succeeds.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, DesiredCapacity=2)
    assert sizes() == (0, 2, 2), f"DesiredCapacity=2 under MaxSize=2 read back {sizes()!r}"

    # The neighbouring edge, the other direction: lowering MaxSize alone below the stored
    # DesiredCapacity is accepted, and Desired is clamped down rather than left inconsistent.
    before = _activity_ids(asg, name)
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MaxSize=1)
    assert sizes() == (0, 1, 1), f"lowering MaxSize to 1 under Desired 2 read back {sizes()!r}"

    # The clamp itself is not a scaling decision: it adds no activity record, unlike a real
    # scale-in, which would. (With Launch suspended and no instance ever having started, there is
    # nothing to terminate either way, but the clamp must not go through the activity-logging path.)
    after = _activity_ids(asg, name)
    assert after == before, (
        f"the MaxSize-triggered clamp recorded new scaling activities {after - before!r}; it "
        f"must be UpdateAutoScalingGroup's own bookkeeping, not a queued scaling activity"
    )


# ===== local helpers (self-contained) =====
def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 10.0,
          description: str = "condition") -> None:
    """Poll `probe()` until `predicate` holds; RAISES on the deadline rather than giving up quietly."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if predicate(value):
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"{description} not met within {timeout_s}s; last {value!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error")


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource stays discoverable by tag alone."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, once the deadline passes, RAISES: a swallowed
    failure here is an invisible leak (RF-H3).
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(5.0)


def _network(ctx, ec2) -> tuple[str, str]:
    """A tagged VPC with one subnet and a no-ingress security group; the VPC is deleted last
    (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock="10.80.0.0/16",
                         TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))

    sname = ctx.unique_name("sim2real-asgssh-subnet-")
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.80.1.0/24", AvailabilityZone=_usable_az(ec2),
        TagSpecifications=_tagspec("subnet", sname))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))

    gname = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=gname, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", gname))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     f"security group {sg}"))
    return subnet, sg


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _al2023_ami(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 AMI in this region (what CDK's latestAmazonLinux2023
    resolves to), found by describe_images rather than pinned: AMI ids are per region and age out."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, "describe_images found no Amazon-owned AL2023 x86_64 AMI in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instance_data(ami: str, subnet: str, sg: str) -> dict:
    """A minimal launch template body: t3.micro, IMDSv2, ONE interface in `subnet`, NO key."""
    nic = {"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg], "DeleteOnTermination": True}
    return {"InstanceType": "t3.micro", "ImageId": ami,
            "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                                "HttpEndpoint": "enabled"},
            "NetworkInterfaces": [nic],
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": "sim2real", "Value": "asgssh"}]}]}


def _launch_template(ctx, ec2, data: dict) -> str:
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=data,
        TagSpecifications=_tagspec("launch-template", name))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))
    return lt_id


def _asg(ctx, asg, lt_id: str, subnet: str, *, max_size: int = 1) -> str:
    """An Auto Scaling group of at most `max_size`, deleted (forced) and waited out in cleanup.

    A freshly created launch template can be refused for a few seconds while it propagates, so the
    create retries exactly that refusal, bounded.
    """
    name = ctx.unique_name("sim2real-asgssh-asg-")
    tags = [{"Key": "sim2real", "Value": "asgssh", "PropagateAtLaunch": True}]

    def _gone() -> None:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return  # the check deleted it itself
        try:
            asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
        except ClientError:
            pass
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
              ["AutoScalingGroups"], lambda groups: not groups, timeout_s=_ASG_DRAIN_DEADLINE_S,
              description=f"ASG {name} drained")

    deadline = time.monotonic() + 120.0
    while True:
        try:
            asg.create_auto_scaling_group(
                AutoScalingGroupName=name, MinSize=0, MaxSize=max_size, DesiredCapacity=0,
                VPCZoneIdentifier=subnet, Tags=tags,
                LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"})
            break
        except ClientError as exc:
            fresh = "not valid" in str(exc) or "InvalidLaunchTemplate" in str(exc)
            if not fresh or time.monotonic() > deadline:
                raise
            time.sleep(5.0)
    ctx.on_cleanup(lambda: _teardown(_gone, f"auto scaling group {name}", timeout_s=60.0))
    return name


def _group(asg, name: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {name} should return it once; got {groups!r}"
    return groups[0]


def _activity_ids(asg, name: str) -> set[str]:
    """The group's current scaling-activity ids, read through a call the clamp itself never makes."""
    return {a["ActivityId"] for a in
            asg.describe_scaling_activities(AutoScalingGroupName=name)["Activities"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
