"""delete-tags-by-key-alone-removes-tag-and-wrong-value-keeps-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-by-key-alone-removes-tag-and-wrong-value-keeps-it"
GROUP = "tags"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _template(ctx, ec2) -> str:
    """A minimal launch template the group can reference; deleted after the group."""
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-dtk-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    ctx.on_cleanup(_drop_template(ec2, name))
    return name


def _drop_template(ec2, name):
    def undo() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise
    return undo


def _drop_group(asg, name):
    """Force-delete the group if it exists and wait until DescribeAutoScalingGroups omits it."""
    def undo() -> None:
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        deadline = time.monotonic() + 240
        while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            if time.monotonic() > deadline:
                raise AssertionError(f"group {name} still listed 240 s after its delete")
            time.sleep(2)
    return undo


def _tag_map(asg, group: str) -> dict:
    pages = asg.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "auto-scaling-group", "Values": [group]}]
    )
    return {t["Key"]: t["Value"] for page in pages for t in page["Tags"]}


def _until(read, ok, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s:.0f} s for {what}; last read {value!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags given only a key removes that tag whatever its value, while a key paired with a
    value the tag does not hold deletes nothing and leaves the tag and its value in place.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/delete-tag.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    template = _template(ctx, ec2)
    group = ctx.unique_name("sim2real-dtk-")

    def tag(key: str, value: str) -> dict:
        return {"ResourceId": group, "ResourceType": "auto-scaling-group", "Key": key,
                "Value": value, "PropagateAtLaunch": False}

    ctx.on_cleanup(_drop_group(asg, group))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[tag("sim2real", CHECK), tag("colour", "amber"), tag("shape", "square"),
              tag("size", "small")],
    )
    start = _until(lambda: _tag_map(asg, group), lambda m: len(m) == 4, "the four tags to list")
    assert start == {"sim2real": CHECK, "colour": "amber", "shape": "square", "size": "small"}, (
        f"the group was created with four tags but DescribeTags lists {start!r}"
    )

    asg.delete_tags(Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group",
                           "Key": "colour"}])
    after_key = _until(lambda: _tag_map(asg, group), lambda m: "colour" not in m,
                       "the key-only delete to remove colour")
    assert after_key == {"sim2real": CHECK, "shape": "square", "size": "small"}, (
        f"deleting colour by key alone left {after_key!r}; only colour should be gone"
    )

    asg.delete_tags(Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group",
                           "Key": "shape", "Value": "circle"}])
    asg.delete_tags(Tags=[{"ResourceId": group, "ResourceType": "auto-scaling-group",
                           "Key": "size", "Value": "small"}])
    # size's matching delete was sent after shape's mismatched one; once it shows, both were applied.
    final = _until(lambda: _tag_map(asg, group), lambda m: "size" not in m,
                   "the matching key and value delete to remove size")
    assert final == {"sim2real": CHECK, "shape": "square"}, (
        f"after a mismatched-value delete of shape and a matching delete of size, tags are "
        f"{final!r}; expected shape to survive with value 'square'"
    )

    described = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(described) == 1, f"DescribeAutoScalingGroups returned {len(described)} groups"
    on_group = {t["Key"]: t["Value"] for t in described[0]["Tags"]}
    assert on_group == {"sim2real": CHECK, "shape": "square"}, (
        f"the group's own Tags read {on_group!r}, which disagrees with DescribeTags {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
