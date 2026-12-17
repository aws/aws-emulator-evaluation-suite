"""delete-tags-with-a-mismatched-value-keeps-the-tag."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-with-a-mismatched-value-keeps-the-tag"
GROUP = "tagging"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_RESOURCE = "auto-scaling-group"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_until(read, ready, what: str, *, budget_s: float = 120.0):
    """Return ``read()`` once ``ready`` holds for it; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _tag_map(asg, group: str) -> dict:
    """The group's tags as DescribeTags reports them, key to value."""
    found = {}
    pages = asg.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "auto-scaling-group", "Values": [group]}]
    )
    for page in pages:
        for t in page["Tags"]:
            found[t["Key"]] = t["Value"]
    return found


def _group_tag_map(asg, group: str) -> dict:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(groups) == 1, f"describing {group!r} returned {len(groups)} groups"
    return {t["Key"]: t["Value"] for t in groups[0]["Tags"]}


def _delete_group(asg, name: str) -> None:
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of group {name}",
        budget_s=600.0,
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DeleteTags naming a tag's key with a value other than the stored one leaves that tag in
    place; the same key sent without a value removes it, and a second tag is untouched by both.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/delete-tag.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-dtag-lt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-dtag-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=net.subnets[net.availability_zones[0]],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_group(asg, group)))

    def tag(key: str, value: str | None = None) -> dict:
        t = {"ResourceId": group, "ResourceType": _RESOURCE, "Key": key}
        if value is not None:
            t["Value"] = value
        return t

    added = [
        {**tag("cost-centre", "alpha"), "PropagateAtLaunch": False},
        {**tag("owner-team", "platform"), "PropagateAtLaunch": False},
    ]
    asg.create_or_update_tags(Tags=added)
    ctx.on_cleanup(
        _teardown(lambda: asg.delete_tags(Tags=[tag(t["Key"]) for t in added]))
    )
    wanted = {"sim2real": CHECK, "cost-centre": "alpha", "owner-team": "platform"}
    _wait_until(lambda: _tag_map(asg, group), lambda m: m == wanted, "the two new tags appearing")

    asg.delete_tags(Tags=[tag("cost-centre", "beta")])

    # Three reads in a row must agree: a delete that lands late would show up in one of them.
    reads = [_tag_map(asg, group) for _ in range(3)]
    for seen in reads:
        assert seen == wanted, (
            f"after DeleteTags with value 'beta' for a tag stored as 'alpha', DescribeTags gave "
            f"{seen!r}, expected {wanted!r}"
        )
    in_group = _group_tag_map(asg, group)
    assert in_group == wanted, (
        f"the group's own Tags after the mismatched delete were {in_group!r}, expected {wanted!r}"
    )

    asg.delete_tags(Tags=[tag("cost-centre")])
    remaining = {"sim2real": CHECK, "owner-team": "platform"}
    after = _wait_until(
        lambda: _tag_map(asg, group),
        lambda m: "cost-centre" not in m,
        "the key-only delete removing cost-centre",
    )
    assert after == remaining, f"after the key-only delete DescribeTags gave {after!r}, expected {remaining!r}"
    in_group = _wait_until(
        lambda: _group_tag_map(asg, group),
        lambda m: "cost-centre" not in m,
        "the group's own Tags dropping cost-centre",
    )
    assert in_group == remaining, f"the group's own Tags were {in_group!r}, expected {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
