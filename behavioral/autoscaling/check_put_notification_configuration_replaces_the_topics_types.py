"""put-notification-configuration-replaces-the-topics-types."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-notification-configuration-replaces-the-topics-types"
GROUP = "notifications"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCH = "autoscaling:EC2_INSTANCE_LAUNCH"
_LAUNCH_ERROR = "autoscaling:EC2_INSTANCE_LAUNCH_ERROR"
_TERMINATE = "autoscaling:EC2_INSTANCE_TERMINATE"
_TERMINATE_ERROR = "autoscaling:EC2_INSTANCE_TERMINATE_ERROR"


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


def _rows(asg, group: str) -> set:
    """Every (topic, type) row DescribeNotificationConfigurations holds for ``group``."""
    pages = asg.get_paginator("describe_notification_configurations").paginate(
        AutoScalingGroupNames=[group]
    )
    rows = set()
    for page in pages:
        for c in page["NotificationConfigurations"]:
            assert c["AutoScalingGroupName"] == group, f"a row named group {c['AutoScalingGroupName']!r}"
            rows.add((c["TopicARN"], c["NotificationType"]))
    return rows


def _settle(asg, group: str, want: set) -> set:
    stop = time.monotonic() + 60
    while True:
        rows = _rows(asg, group)
        if rows == want:
            return rows
        if time.monotonic() > stop:
            raise AssertionError(f"rows never became {sorted(want)!r}; last read {sorted(rows)!r}")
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


def _topic(ctx, sns, label: str) -> str:
    name = ctx.unique_name(f"sim2real-asg-notify-{label}-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"topic ARN had an unexpected form: {arn!r}"
    )
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutNotificationConfiguration replaces the notification types of the topic it names, leaving
    another topic's rows on the same group as they were, and each row reads back as it was set;
    DeleteNotificationConfiguration then removes only the rows of the topic it names.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutNotificationConfiguration.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    sns = ctx.client("sns")
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    first = _topic(ctx, sns, "a")
    second = _topic(ctx, sns, "b")

    template = ctx.unique_name("sim2real-asg-notify-lt-")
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

    group = ctx.unique_name("sim2real-asg-notify-")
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

    asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=first, NotificationTypes=[_LAUNCH, _TERMINATE]
    )
    asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=second, NotificationTypes=[_LAUNCH_ERROR]
    )
    want = {(first, _LAUNCH), (first, _TERMINATE), (second, _LAUNCH_ERROR)}
    rows = _settle(asg, group, want)
    assert rows == want, f"after two puts the rows were {sorted(rows)!r}, expected {sorted(want)!r}"

    # A second put on the first topic replaces its two types with the one it names.
    asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=first, NotificationTypes=[_TERMINATE_ERROR]
    )
    want = {(first, _TERMINATE_ERROR), (second, _LAUNCH_ERROR)}
    rows = _settle(asg, group, want)
    assert rows == want, f"after the replacing put the rows were {sorted(rows)!r}, expected {sorted(want)!r}"

    by_topic = sorted(
        (c["TopicARN"], c["NotificationType"])
        for c in asg.describe_notification_configurations(AutoScalingGroupNames=[group])[
            "NotificationConfigurations"
        ]
        if c["TopicARN"] == second
    )
    assert by_topic == [(second, _LAUNCH_ERROR)], f"the untouched topic's rows were {by_topic!r}"

    asg.delete_notification_configuration(AutoScalingGroupName=group, TopicARN=first)
    want = {(second, _LAUNCH_ERROR)}
    rows = _settle(asg, group, want)
    assert rows == want, f"after deleting the first topic's configuration the rows were {sorted(rows)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
