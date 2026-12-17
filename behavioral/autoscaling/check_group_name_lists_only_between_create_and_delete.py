"""group-name-lists-only-between-create-and-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-name-lists-only-between-create-and-delete"
GROUP = "group-lifecycle"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _names(asg, *names: str) -> list:
    """Group names DescribeAutoScalingGroups answers for ``names``, following every page."""
    pages = asg.get_paginator("describe_auto_scaling_groups").paginate(
        AutoScalingGroupNames=list(names)
    )
    return sorted(g["AutoScalingGroupName"] for p in pages for g in p["AutoScalingGroups"])


def _until(read, done, budget_s: float, what: str):
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {budget_s} s; last read {value!r}")
        time.sleep(2)


def _drop_group(asg, name: str) -> None:
    """Delete the group if it still lists, then wait until no describe lists it."""
    if not _names(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(lambda: _names(asg, name), lambda v: v == [], 45, "the group's teardown")


@tags("axis:happy-path", "cap:c4", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group name describes as an empty list before CreateAutoScalingGroup, as that one group after
    it, and as an empty list again, not an error, once DeleteAutoScalingGroup completes.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeAutoScalingGroups.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    name = ctx.unique_name("sim2real-asg-exists-")
    never = ctx.unique_name("sim2real-asg-never-")

    before = _names(asg, name, never)
    assert before == [], f"names no group holds yet described as {before!r}"

    template = ctx.unique_name("sim2real-asg-exists-lt-")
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

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Default"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(asg, name))

    listed = _until(lambda: _names(asg, name, never), lambda v: v != [], 120, "the group listing")
    assert listed == [name], f"after create, the two names described as {listed!r}, expected [{name!r}]"

    group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    arn = group["AutoScalingGroupARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:autoscaling:{re.escape(ctx.region)}:{ctx.account}:autoScalingGroup:"
        rf"[0-9a-f-]{{36}}:autoScalingGroupName/{re.escape(name)}",
        arn,
    ), f"group ARN had an unexpected form: {arn!r}"
    assert (group["MinSize"], group["MaxSize"], group["DesiredCapacity"], group["Instances"]) == (
        0, 1, 0, []
    ), f"the empty group described as {group['MinSize']}/{group['MaxSize']}/{group['DesiredCapacity']}"

    tagged = sorted(
        g["AutoScalingGroupName"]
        for p in asg.get_paginator("describe_auto_scaling_groups").paginate(
            Filters=[{"Name": "tag-value", "Values": [CHECK]}]
        )
        for g in p["AutoScalingGroups"]
    )
    assert name in tagged, f"the tag-value filter missed the group; it found {len(tagged)} groups"

    asg.delete_auto_scaling_group(AutoScalingGroupName=name)
    after = _until(lambda: _names(asg, name, never), lambda v: v == [], 240, "the group's removal")
    assert after == [], f"after delete, the two names described as {after!r}"

    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("deleting the already deleted group succeeded")
    expected = ("ValidationError", f"AutoScalingGroup name not found - AutoScalingGroup '{name}' not found")
    assert got == expected, (
        f"a second delete of the removed group answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
