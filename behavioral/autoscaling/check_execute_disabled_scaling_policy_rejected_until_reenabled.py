"""execute-disabled-scaling-policy-rejected-until-reenabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-disabled-scaling-policy-rejected-until-reenabled"
GROUP = "scaling-policies"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; success is a failure of the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


def _launch_template(ctx, ec2) -> str:
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-dpol-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )

    def delete() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise

    ctx.on_cleanup(delete)
    return name


def _force_delete(asg, name: str) -> None:
    """ForceDelete the group (it may hold a launched instance) and wait until it no longer lists."""
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 420
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 420 s after ForceDelete")
        time.sleep(2)


def _desired(asg, name: str) -> int:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0][
        "DesiredCapacity"
    ]


def _enabled_flag(asg, group: str, policy: str):
    found = asg.describe_policies(AutoScalingGroupName=group, PolicyNames=[policy])["ScalingPolicies"]
    assert len(found) == 1, f"DescribePolicies returned {len(found)} entries for the policy"
    return found[0]["Enabled"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A policy put with Enabled false reads back Enabled false and ExecutePolicy refuses it, leaving
    desired capacity alone; re-enabled, it reads Enabled true and the same execute changes capacity.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/as-enable-disable-scaling-policy.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    template = _launch_template(ctx, ec2)
    group = ctx.unique_name("sim2real-dpol-")
    policy = ctx.unique_name("sim2real-step-up-")

    ctx.on_cleanup(lambda: _force_delete(asg, group))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=2, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "sim2real",
               "Value": CHECK, "PropagateAtLaunch": True}],
    )
    # With Launch suspended a raised desired capacity is recorded but starts no instance.
    asg.suspend_processes(AutoScalingGroupName=group, ScalingProcesses=["Launch"])

    def put(enabled: bool) -> None:
        asg.put_scaling_policy(
            AutoScalingGroupName=group, PolicyName=policy, PolicyType="SimpleScaling",
            AdjustmentType="ChangeInCapacity", ScalingAdjustment=1, Enabled=enabled,
        )

    put(False)
    assert _enabled_flag(asg, group, policy) is False, "a policy put with Enabled=False must read back False"

    code, message = _refused(lambda: asg.execute_policy(
        AutoScalingGroupName=group, PolicyName=policy, HonorCooldown=False
    ))
    assert code == "ValidationError", f"executing the disabled policy answered code {code!r}, expected ValidationError"
    # The message names the policy between a fixed lead and a fixed tail.
    assert (message.startswith("Cannot execute a disabled policy. Enable the ")
            and message.endswith(" policy and try again")), (
        f"executing the disabled policy answered message {message!r}"
    )
    assert policy in message, "the refusal message must name the disabled policy"
    held = _desired(asg, group)
    assert held == 0, f"the refused execute moved desired capacity from 0 to {held}"

    put(True)
    assert _enabled_flag(asg, group, policy) is True, "the policy put again with Enabled=True must read back True"

    asg.execute_policy(AutoScalingGroupName=group, PolicyName=policy, HonorCooldown=False)
    deadline = time.monotonic() + 60
    now = _desired(asg, group)
    while now != 1 and time.monotonic() < deadline:
        time.sleep(1)
        now = _desired(asg, group)
    assert now == 1, f"executing the re-enabled +1 policy left desired capacity at {now}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
