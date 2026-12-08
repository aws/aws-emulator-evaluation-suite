"""describe-notification-configurations-pages-one-record-at-a-time."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-notification-configurations-pages-one-record-at-a-time"
GROUP = "pagination"
SERVICES = ["autoscaling"]

_KINDS = ["autoscaling:EC2_INSTANCE_LAUNCH", "autoscaling:EC2_INSTANCE_TERMINATE"]
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _gone_ok(undo, *absent_codes: str):
    """Cleanup wrapper: the named codes mean already deleted, any other failure raises."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read`` until ``done`` holds; raises naming ``what`` when the budget ends."""
    end = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _network(ctx, ec2) -> str:
    """A VPC and one subnet of this check's own, in an available zone; returns the subnet id."""
    vpc = ec2.create_vpc(
        CidrBlock="10.93.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.93.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    return subnet


def _empty_group(ctx, asg, ec2, subnet: str) -> str:
    """A group of capacity zero on a launch template of its own; its delete waits until it is gone."""
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-ncpg-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    group = ctx.unique_name("sim2real-ncpg-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))
    return group


def _delete_group(ctx, asg, group: str) -> None:
    """Force-delete the group and poll until no read returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err.get("Message", "")):
            raise
    _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"],
        lambda groups: not groups,
        f"deletion of group {group}",
        max(60.0, min(600.0, ctx.time_left() - 30)),
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxRecords 1, a group's two notification configurations come back across pages linked by
    NextToken: each page holds at most one, none repeats, the union is exactly what was put, and
    the last page carries no token.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    sns = ctx.client("sns")

    subnet = _network(ctx, ec2)
    group = _empty_group(ctx, asg, ec2, subnet)

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-ncpg-topic-"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    assert topic.startswith("arn:") and topic.split(":")[2] == "sns", f"CreateTopic returned {topic!r}"

    asg.put_notification_configuration(
        AutoScalingGroupName=group, TopicARN=topic, NotificationTypes=_KINDS
    )
    ctx.on_cleanup(_gone_ok(
        lambda: asg.delete_notification_configuration(AutoScalingGroupName=group, TopicARN=topic),
        "ValidationError",
    ))
    expected = sorted((group, topic, kind) for kind in _KINDS)

    # The unpaged read is the control: both configurations, one page, no continuation.
    whole = _wait_for(
        lambda: asg.describe_notification_configurations(AutoScalingGroupNames=[group]),
        lambda r: len(r["NotificationConfigurations"]) == len(_KINDS),
        "both notification configurations listing",
        max(30.0, min(120.0, ctx.time_left() - 120)),
    )
    got_whole = sorted(
        (c["AutoScalingGroupName"], c["TopicARN"], c["NotificationType"])
        for c in whole["NotificationConfigurations"]
    )
    assert got_whole == expected, f"the unpaged read returned {got_whole!r}, expected {expected!r}"
    assert "NextToken" not in whole, f"the unpaged read carried a NextToken: {whole.get('NextToken')!r}"

    pages = []
    token = None
    for _ in range(len(_KINDS) + 3):
        kwargs = {"AutoScalingGroupNames": [group], "MaxRecords": 1}
        if token is not None:
            kwargs["NextToken"] = token
        page = asg.describe_notification_configurations(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if token is None:
            break
    assert token is None, f"paging did not end after {len(pages)} pages; still handed a NextToken"

    first = pages[0]
    assert isinstance(first.get("NextToken"), str) and first["NextToken"], (
        f"the first page of one record held back a configuration but returned no NextToken: {first!r}"
    )
    sizes = [len(p["NotificationConfigurations"]) for p in pages]
    assert all(n <= 1 for n in sizes), f"a page exceeded MaxRecords 1; page sizes were {sizes!r}"
    paged = [
        (c["AutoScalingGroupName"], c["TopicARN"], c["NotificationType"])
        for p in pages
        for c in p["NotificationConfigurations"]
    ]
    assert len(paged) == len(set(paged)), f"a configuration came back on two pages: {paged!r}"
    assert sorted(paged) == expected, f"the pages together held {sorted(paged)!r}, expected {expected!r}"
    assert "NextToken" not in pages[-1], f"the last page still carried a NextToken: {pages[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
