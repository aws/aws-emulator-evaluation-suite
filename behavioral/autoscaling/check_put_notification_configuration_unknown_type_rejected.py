"""put-notification-configuration-unknown-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-notification-configuration-unknown-type-rejected"
GROUP = "notifications"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KNOWN = "autoscaling:EC2_INSTANCE_LAUNCH"
_UNKNOWN = "autoscaling:EC2_INSTANCE_REBOOT"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _types(asg, group: str, topic: str) -> list:
    pages = asg.get_paginator("describe_notification_configurations").paginate(
        AutoScalingGroupNames=[group]
    )
    return sorted(
        c["NotificationType"] for p in pages for c in p["NotificationConfigurations"]
        if c["TopicARN"] == topic
    )


def _types_become(asg, group: str, topic: str, want: list) -> list:
    stop = time.monotonic() + 60
    while True:
        got = _types(asg, group, topic)
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"the topic's types never became {want!r}; last read {got!r}")
        time.sleep(2)


def _drop_group(asg, name: str) -> None:
    """Delete the group if it still lists, then wait until no describe lists it."""
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    stop = time.monotonic() + 45
    while True:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"group {name} still listed 45 s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutNotificationConfiguration naming a type outside the notification types is refused with
    ValidationError and leaves the topic's existing configuration as it was.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-sns-notifications.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    sns = ctx.client("sns")
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    topic_name = ctx.unique_name("sim2real-asg-badtype-")
    topic = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}", topic
    ), f"topic ARN had an unexpected form: {topic!r}"

    template = ctx.unique_name("sim2real-asg-badtype-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateName=template),
            "InvalidLaunchTemplateName.NotFoundException",
        )
    )

    group = ctx.unique_name("sim2real-asg-badtype-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Default"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(asg, group))

    # Positive control: a known type on the same group and topic is accepted and reads back.
    asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=topic, NotificationTypes=[_KNOWN]
    )
    accepted = _types_become(asg, group, topic, [_KNOWN])
    assert accepted == [_KNOWN], f"after the accepted put the topic's types were {accepted!r}"

    got = _refusal(
        lambda: asg.put_notification_configuration(
            AutoScalingGroupName=group, TopicARN=topic, NotificationTypes=[_KNOWN, _UNKNOWN]
        )
    )
    assert got == ("ValidationError", f'"{_UNKNOWN}" is not a valid Notification Type.'), (
        f"an unknown notification type was answered with {got!r}"
    )

    # The refused put replaced nothing: the topic still carries only the known type.
    after = _types(asg, group, topic)
    assert after == [_KNOWN], f"after the refused put the topic's types were {after!r}"

    # The same request without the unknown type succeeds.
    asg.put_notification_configuration(
        AutoScalingGroupName=group,
        TopicARN=topic,
        NotificationTypes=[_KNOWN, "autoscaling:EC2_INSTANCE_TERMINATE"],
    )
    both = sorted([_KNOWN, "autoscaling:EC2_INSTANCE_TERMINATE"])
    widened = _types_become(asg, group, topic, both)
    assert widened == both, f"after the legal put the topic's types were {widened!r}, expected {both!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
