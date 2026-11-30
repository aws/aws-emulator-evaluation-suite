"""update-asg-refused-for-desired-above-max-applies-none-of-its-fields."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-asg-refused-for-desired-above-max-applies-none-of-its-fields"
GROUP = "capacity-bounds"
SERVICES = ["autoscaling", "ec2"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An UpdateAutoScalingGroup refused because DesiredCapacity exceeds MaxSize applies none of the
    other fields in the same request (grace period, cooldown), and the identical request with an
    in-bounds desired count applies all of them, so a failed reconfiguration leaves no half-state.
    """
    asg = ctx.client("autoscaling")
    tok = ctx.unique_name("sim2real-asgatomic-")
    lt_id = _launch_template(ctx, tok)
    name = _asg(ctx, tok, lt_id, MinSize=0, MaxSize=2, DesiredCapacity=0,
                HealthCheckGracePeriod=300, DefaultCooldown=300)

    def fields() -> tuple[int, int, int, int]:
        g = _group(ctx, name)
        return g["MaxSize"], g["DesiredCapacity"], g["HealthCheckGracePeriod"], g["DefaultCooldown"]

    assert fields() == (2, 0, 300, 300), f"setup must read back 2/0/300/300, got {fields()!r}"

    got = _error(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, DesiredCapacity=3, HealthCheckGracePeriod=120,
        DefaultCooldown=60))
    assert got == ("ValidationError",
                   "Desired capacity:3 must be between the specified min size:0 and max size:2"), (
        f"UpdateAutoScalingGroup with desired 3 over max 2 was answered {got!r}"
    )
    assert fields() == (2, 0, 300, 300), (
        f"the refused update must apply none of its fields (max/desired/grace/cooldown stay "
        f"2/0/300/300), got {fields()!r}"
    )

    # The identical request, desired brought inside the bounds, applies every field.
    asg.update_auto_scaling_group(AutoScalingGroupName=name, DesiredCapacity=2,
                                  HealthCheckGracePeriod=120, DefaultCooldown=60)
    assert fields() == (2, 2, 120, 60), (
        f"the in-bounds update must apply desired, grace and cooldown together (2/2/120/60), got "
        f"{fields()!r}"
    )
    assert _group(ctx, name)["Instances"] == [], "a suspended Launch process still launched"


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
