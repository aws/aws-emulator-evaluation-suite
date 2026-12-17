"""delete-tags-aws-reserved-prefix-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-aws-reserved-prefix-key-rejected"
GROUP = "tags"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _make_template(ctx, ec2) -> str:
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-awstag-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )

    def undo() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise

    ctx.on_cleanup(undo)
    return name


def _remove_group(asg, name: str) -> None:
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 240
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 240 s after ForceDelete")
        time.sleep(2)


def _keys(asg, group: str) -> dict:
    pages = asg.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "auto-scaling-group", "Values": [group]}]
    )
    return {t["Key"]: t["Value"] for page in pages for t in page["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTags refuses a key under the reserved aws: prefix and removes nothing, while the
    same request naming the unprefixed key deletes that tag.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-tagging.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    template = _make_template(ctx, ec2)
    group = ctx.unique_name("sim2real-awstag-")
    ctx.on_cleanup(lambda: _remove_group(asg, group))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[
            {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "sim2real",
             "Value": CHECK, "PropagateAtLaunch": False},
            {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": "origin",
             "Value": "workshop", "PropagateAtLaunch": False},
        ],
    )
    before = _keys(asg, group)
    assert before == {"sim2real": CHECK, "origin": "workshop"}, f"tags after create: {before!r}"

    reserved = "aws:origin"
    got = _refusal(lambda: asg.delete_tags(Tags=[
        {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": reserved}
    ]))
    assert got == ("ValidationError", f"Your account is not allowed to delete tag {reserved}"), (
        f"deleting the reserved key {reserved!r} answered {got!r}"
    )
    unchanged = _keys(asg, group)
    assert unchanged == before, f"the refused delete changed the tags from {before!r} to {unchanged!r}"

    asg.delete_tags(Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group",
                           "Key": "origin"}])
    deadline = time.monotonic() + 60
    remaining = _keys(asg, group)
    while "origin" in remaining and time.monotonic() < deadline:
        time.sleep(1)
        remaining = _keys(asg, group)
    assert remaining == {"sim2real": CHECK}, (
        f"deleting the unprefixed key origin left {remaining!r}; expected only sim2real"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
