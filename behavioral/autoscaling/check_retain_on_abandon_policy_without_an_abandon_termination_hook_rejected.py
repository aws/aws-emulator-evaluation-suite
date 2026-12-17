"""retain-on-abandon-policy-without-an-abandon-termination-hook-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retain-on-abandon-policy-without-an-abandon-termination-hook-rejected"
GROUP = "instance-retention"
SERVICES = ["autoscaling"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_OWNER = {"Key": "sim2real", "Value": CHECK}


def _described(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; the pause grows from 2 s so a ready target answers at once."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        value = read()
    return value


def _drop_template(ec2, template_id: str) -> None:
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


def _drop_group(asg, name: str) -> None:
    """Delete the empty group and wait until it no longer describes.

    A group whose retain trigger is set refuses a forced delete, so it is switched to terminate first."""
    groups = _described(asg, name)
    if not groups:
        return
    if groups[0].get("InstanceLifecyclePolicy"):
        asg.update_auto_scaling_group(AutoScalingGroupName=name, InstanceLifecyclePolicy={
            "RetentionTriggers": {"TerminateHookAbandon": "terminate"}})
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: _described(asg, name), lambda g: g == [],
              f"group {name} to stop describing", budget_s=300.0)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Auto Scaling refuses a retain-on-abandon lifecycle policy whose only termination hook defaults
    to CONTINUE and creates no group; the same request with an ABANDON default creates it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/configure-instance-retention.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    subnet = ctx.network().subnet_ids[0]

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-retain-hook-lt-"),
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_OWNER]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _drop_template(ec2, template_id))

    name = ctx.unique_name("sim2real-retain-hook-asg-")
    hook = "sim2real-drain"

    def create(default_result: str):
        return asg.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
            VPCZoneIdentifier=subnet,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Default"},
            InstanceLifecyclePolicy={"RetentionTriggers": {"TerminateHookAbandon": "retain"}},
            LifecycleHookSpecificationList=[{
                "LifecycleHookName": hook,
                "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
                "HeartbeatTimeout": 300, "DefaultResult": default_result}],
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}])

    ctx.on_cleanup(lambda: _drop_group(asg, name))
    got = _refusal(lambda: create("CONTINUE"))
    assert got == ("InvalidQueryParameter",
                   "InstanceLifecyclePolicy requires at least one terminate lifecycle hook with "
                   "default result ABANDON. Configure a terminate lifecycle hook with ABANDON "
                   "result, or remove InstanceLifecyclePolicy and try again."), (
        f"a CONTINUE-only termination hook beside the policy answered {got!r}")
    left = _described(asg, name)
    assert left == [], f"the refused create left a group behind: {left!r}"

    create("ABANDON")
    group = _wait_for(lambda: _described(asg, name), lambda g: len(g) == 1,
                      f"group {name} to describe after the accepted create", budget_s=120.0)[0]
    assert group.get("InstanceLifecyclePolicy") == {
        "RetentionTriggers": {"TerminateHookAbandon": "retain"}}, (
        f"the accepted group describes its lifecycle policy as {group.get('InstanceLifecyclePolicy')!r}")
    hooks = [(h["LifecycleHookName"], h["LifecycleTransition"], h["DefaultResult"])
             for h in asg.describe_lifecycle_hooks(AutoScalingGroupName=name)["LifecycleHooks"]]
    assert hooks == [(hook, "autoscaling:EC2_INSTANCE_TERMINATING", "ABANDON")], (
        f"the accepted group's lifecycle hooks read {hooks!r}")

    _drop_group(asg, name)
    assert _described(asg, name) == [], "the group still describes after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
