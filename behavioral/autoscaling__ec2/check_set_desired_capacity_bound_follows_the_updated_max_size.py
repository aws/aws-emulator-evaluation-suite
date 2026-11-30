"""set-desired-capacity-bound-follows-the-updated-max-size."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-desired-capacity-bound-follows-the-updated-max-size"
GROUP = "capacity-bounds"
SERVICES = ["autoscaling", "ec2"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """SetDesiredCapacity checks the group's CURRENT MaxSize: a count accepted at max 3 is refused
    once UpdateAutoScalingGroup lowers max to 2, and the identical call is accepted again after max
    is raised back, so a scale-up script sees the bound the group has now.
    """
    asg = ctx.client("autoscaling")
    tok = ctx.unique_name("sim2real-asgbound-")
    lt_id = _launch_template(ctx, tok)
    name = _asg(ctx, tok, lt_id, MinSize=0, MaxSize=3, DesiredCapacity=0)

    # Positive control: 3 fits a group whose MaxSize is 3.
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=3)
    g = _group(ctx, name)
    assert (g["MaxSize"], g["DesiredCapacity"]) == (3, 3), (
        f"SetDesiredCapacity 3 under max 3 must apply, read back max/desired "
        f"{(g['MaxSize'], g['DesiredCapacity'])!r}"
    )
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=0)

    # Break exactly one thing: lower MaxSize without touching DesiredCapacity.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MaxSize=2)
    g = _group(ctx, name)
    assert (g["MinSize"], g["MaxSize"], g["DesiredCapacity"]) == (0, 2, 0), (
        f"lowering MaxSize to 2 must read back 0/2/0, got "
        f"{(g['MinSize'], g['MaxSize'], g['DesiredCapacity'])!r}"
    )

    got = _error(lambda: asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=3))
    assert got == ("ValidationError",
                   "New SetDesiredCapacity value 3 is above max value 2 for the AutoScalingGroup."), (
        f"SetDesiredCapacity 3 against the lowered max 2 was answered {got!r}"
    )
    g = _group(ctx, name)
    assert (g["MaxSize"], g["DesiredCapacity"]) == (2, 0), (
        f"the refused call must leave max/desired at 2/0, got "
        f"{(g['MaxSize'], g['DesiredCapacity'])!r}"
    )

    # Restore the one thing; the identical call now succeeds.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MaxSize=3)
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=3)
    g = _group(ctx, name)
    assert (g["MaxSize"], g["DesiredCapacity"]) == (3, 3), (
        f"with MaxSize raised back to 3 the identical SetDesiredCapacity must apply, read back "
        f"{(g['MaxSize'], g['DesiredCapacity'])!r}"
    )
    assert g["Instances"] == [], f"a suspended Launch process still launched {g['Instances']!r}"


_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TEARDOWN_DEADLINE_S = 600.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where real AWS refuses it")


def _launch_template(ctx, name: str) -> str:
    """A t3.micro Amazon Linux 2023 template, tagged; its delete raises on anything but not-found."""
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": ami, "InstanceType": "t3.micro",
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]

    def _delete() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateId=lt_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
                raise

    ctx.on_cleanup(_delete)
    return lt_id


def _asg(ctx, name: str, lt_id: str, **sizing) -> str:
    """An Auto Scaling group in the run's shared network whose Launch process is suspended, so
    capacity numbers move without booting an instance. Its teardown raises on failure."""
    asg = ctx.client("autoscaling")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        VPCZoneIdentifier=",".join(ctx.network().subnet_ids[:2]),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}], **sizing)
    ctx.on_cleanup(lambda: _drain_asg(ctx, name))
    asg.suspend_processes(AutoScalingGroupName=name, ScalingProcesses=["Launch"])
    return name


def _drain_asg(ctx, name: str) -> None:
    """Scale to zero, force-delete, and wait until the group is gone; raises on the deadline."""
    asg = ctx.client("autoscaling")
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ScalingActivityInProgress", "ResourceInUse") or \
                    time.monotonic() >= deadline:
                raise
            time.sleep(5)
    _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
          ["AutoScalingGroups"], lambda groups: not groups, timeout_s=_TEARDOWN_DEADLINE_S,
          interval_s=10.0, description=f"asg {name} deleted")


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
