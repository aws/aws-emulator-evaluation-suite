"""warm-pool-scale-in-terminates-then-launches-a-new-pool-instance."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "warm-pool-scale-in-terminates-then-launches-a-new-pool-instance"
GROUP = "warm-pool"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _cap(ctx, want_s: float) -> float:
    """A poll deadline no later than the check's remaining time, never in the past."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 120.0))


def _until(read, done, cap_s: float, what: str):
    """Read until ``done`` holds; raise naming the last value when ``cap_s`` runs out."""
    deadline = time.monotonic() + cap_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {cap_s:.0f} s")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _zone(ec2) -> str:
    """An available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Instances' interfaces leave the subnet a little after the group is gone: wait them out."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and its warm pool, then wait until the group no longer lists."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        if asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            raise
    deadline = time.monotonic() + 600
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 600 s after its force delete")
        time.sleep(2)


def _in_service(asg, name: str) -> list[str]:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups listed {len(groups)} group(s) for {name}"
    return sorted(i["InstanceId"] for i in groups[0]["Instances"]
                  if i["LifecycleState"] == "InService")


def _pool(asg, name: str) -> dict[str, str]:
    """Instance id to lifecycle state for every instance the warm pool lists, all pages."""
    states: dict[str, str] = {}
    kwargs: dict = {"AutoScalingGroupName": name}
    while True:
        page = asg.describe_warm_pool(**kwargs)
        for inst in page.get("Instances", []):
            states[inst["InstanceId"]] = inst["LifecycleState"]
        if not page.get("NextToken"):
            return states
        kwargs["NextToken"] = page["NextToken"]


def _ec2_state(ec2, instance_id: str) -> str:
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0]["State"]["Name"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With a warm pool and no reuse policy, a scale-in terminates the InService instance in EC2 and
    launches a different instance into the warm pool, which EC2 then reports stopped.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-warm-pools.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    zone = _zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.41.0.0/16", TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.41.1.0/24", AvailabilityZone=zone,
        TagSpecifications=_tags("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}"
    )

    lt_name = ctx.unique_name("sim2real-xsvc-wpsi-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _TYPE,
            "TagSpecifications": _tags("instance") + _tags("volume"),
        },
        TagSpecifications=_tags("launch-template"),
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    name = ctx.unique_name("sim2real-xsvc-wpsi-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": lt_name, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))

    served = _until(lambda: _in_service(asg, name), lambda ids: len(ids) == 1,
                    _cap(ctx, 900), f"group {name} reaching one InService instance")[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", served), f"the group serves instance id {served!r}"

    # MaxSize minus DesiredCapacity is 0, so the pool holds nothing until the group scales in.
    asg.put_warm_pool(AutoScalingGroupName=name, MinSize=0, PoolState="Stopped")
    config = asg.describe_warm_pool(AutoScalingGroupName=name)["WarmPoolConfiguration"]
    assert (config.get("PoolState"), config.get("MinSize"), config.get("InstanceReusePolicy")) == (
        "Stopped", 0, None), f"DescribeWarmPool configuration is {config!r}"
    before = _pool(asg, name)
    assert before == {}, f"a pool sized MaxSize-Desired=0 lists instances {before!r}"

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=0, HonorCooldown=False)

    gone = _until(lambda: _ec2_state(ec2, served), lambda s: s == "terminated",
                  _cap(ctx, 900), f"EC2 state of the scaled-in instance {served}")
    assert gone == "terminated", f"the scaled-in instance is {gone!r} in EC2, expected terminated"

    seen: dict[str, str] = {}

    def read_pool() -> dict[str, str]:
        now = _pool(asg, name)
        seen.update(now)
        return now

    pool = _until(read_pool, lambda p: len(p) == 1 and next(iter(p.values())) == "Warmed:Stopped",
                  _cap(ctx, 1200), f"warm pool of {name} settling on one Warmed:Stopped instance")
    (fresh, state), = pool.items()
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", fresh), f"the warm pool lists instance id {fresh!r}"
    assert fresh != served, (
        f"the warm pool holds the scaled-in instance itself ({state!r}); without a reuse policy "
        f"it must hold a newly launched one"
    )
    assert served not in seen, f"the scaled-in instance appeared in the warm pool as {seen[served]!r}"
    stopped = _until(lambda: _ec2_state(ec2, fresh), lambda s: s == "stopped",
                     _cap(ctx, 600), f"EC2 state of the warm pool instance {fresh}")
    assert stopped == "stopped", f"the warm pool instance is {stopped!r} in EC2, expected stopped"
    left = _in_service(asg, name)
    assert left == [], f"the group still serves {left!r} after scaling in to 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
