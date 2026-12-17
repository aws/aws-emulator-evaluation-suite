"""lifecycle-hook-notification-target-arn-over-255-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-hook-notification-target-arn-over-255-rejected"
GROUP = "validation"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TARGET_LIMIT = 255


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_group(asc, name: str) -> None:
    """Force-delete the group, then read until it no longer lists (bounded)."""
    try:
        asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
            raise
    deadline = time.monotonic() + 240
    while asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 240 s after its delete")
        time.sleep(2)


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        _teardown(undo, "NoSuchEntity")()


def _put_hook_with_target(asc, group, hook, target, role_arn) -> None:
    """PutLifecycleHook naming ``target``; the role's first use waits out IAM propagation."""
    for attempt in range(10):
        try:
            asc.put_lifecycle_hook(
                AutoScalingGroupName=group, LifecycleHookName=hook,
                LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
                NotificationTargetARN=target, RoleARN=role_arn,
                HeartbeatTimeout=120, DefaultResult="CONTINUE",
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "ValidationError"
                           and err["Message"].startswith("Unable to publish test message"))
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _hook(asc, group, hook) -> dict:
    hooks = asc.describe_lifecycle_hooks(
        AutoScalingGroupName=group, LifecycleHookNames=[hook]
    )["LifecycleHooks"]
    assert [h["LifecycleHookName"] for h in hooks] == [hook], (
        f"DescribeLifecycleHooks for {hook!r} answered {hooks!r}"
    )
    return hooks[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutLifecycleHook stores a NotificationTargetARN of exactly 255 characters and refuses 256.

    The refused call leaves the stored target as it was, and an empty string clears it.
    """
    asc = ctx.client("autoscaling")
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    stem = ctx.unique_name("sim2real-behav-ntarn-")
    prefix = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:"
    topic_name = (stem + "-").ljust(_TARGET_LIMIT - len(prefix), "t")
    created = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": stem}])
    topic_arn = created["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert (topic_arn, len(topic_arn)) == (prefix + topic_name, _TARGET_LIMIT), (
        f"topic ARN {topic_arn!r} ({len(topic_arn)} chars), expected {prefix + topic_name!r}"
    )

    role, role_policy = f"{stem}-role", "publish-to-own-topic"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "autoscaling.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": stem}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, role_policy))
    iam.put_role_policy(RoleName=role, PolicyName=role_policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}]}))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=f"{stem}-lt",
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": stem}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound"))

    group, hook = f"{stem}-asg", "launch-wait"
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": stem, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(lambda: _drop_group(asc, group))

    # At the limit: a 255-character ARN of the check's own topic is stored as sent.
    _put_hook_with_target(asc, group, hook, topic_arn, role_arn)
    stored = _hook(asc, group, hook)
    got = (stored.get("NotificationTargetARN"), stored.get("RoleARN"))
    assert got == (topic_arn, role_arn), (
        f"hook stores target/role {got!r}, expected the 255-char topic ARN and the role ARN"
    )

    # One past the limit is refused by the member's length bound.
    over = topic_arn + "t"
    refused = _refusal(lambda: asc.put_lifecycle_hook(
        AutoScalingGroupName=group, LifecycleHookName=hook,
        NotificationTargetARN=over, RoleARN=role_arn))
    code, message = refused
    head, sep, rest = message.partition("Value '")
    quoted, sep2, tail = rest.partition("' at 'notificationTargetARN'")
    got_refusal = (code, head, sep, sep2, tail)
    want_refusal = ("ValidationError", "1 validation error detected: ", "Value '",
                    "' at 'notificationTargetARN'",
                    " failed to satisfy constraint: Member must have length less than or equal "
                    f"to {_TARGET_LIMIT}")
    assert got_refusal == want_refusal, (
        f"256-char target answered {refused!r}, expected {want_refusal!r} around the value"
    )
    assert quoted == over, f"the refusal quotes {quoted!r}, expected the 256-char target sent"
    after = _hook(asc, group, hook).get("NotificationTargetARN")
    assert after == topic_arn, f"after the refusal the hook's target reads {after!r}"

    # The documented lower bound: an empty string overrides the stored target.
    asc.put_lifecycle_hook(AutoScalingGroupName=group, LifecycleHookName=hook,
                           NotificationTargetARN="")
    cleared = _hook(asc, group, hook)
    assert "NotificationTargetARN" not in cleared, (
        f"after an empty NotificationTargetARN the hook reads {cleared!r}"
    )
    assert cleared["LifecycleTransition"] == "autoscaling:EC2_INSTANCE_LAUNCHING", (
        f"clearing the target changed the transition: {cleared!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
