"""scaling-activities-page-by-max-records-until-no-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-activities-page-by-max-records-until-no-token"
GROUP = "pagination"
SERVICES = ["autoscaling"]

_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ACTIVITY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _wait(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _subnet_for(ctx, ec2) -> str:
    """A shared-network subnet whose zone offers the instance type."""
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}; network zones {net.availability_zones!r}"
    return net.subnets[zones[0]]


def _launch_template(ctx, ec2, ssm) -> str:
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    name = ctx.unique_name("sim2real-behav-asgpage-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _INSTANCE_TYPE,
            # No public address: the instances serve nothing and need no inbound path.
            "NetworkInterfaces": [{
                "DeviceIndex": 0,
                "AssociatePublicIpAddress": False,
                "Groups": [ctx.network().security_group_id],
            }],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )

    def _drop() -> None:
        try:
            ec2.delete_launch_template(LaunchTemplateName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return name


def _delete_group(asg, name: str, budget_s: float) -> None:
    """Force-delete the group and wait until a describe no longer lists it."""
    for attempt in range(8):
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ValidationError" and "not found" in exc.response["Error"]["Message"]:
                return
            if code != "ScalingActivityInProgress" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    _wait(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: not groups,
        budget_s,
        f"deletion of group {name}",
    )


def _pages(asg, name: str, page_size: int) -> list[dict]:
    """Every page of the group's activity listing, following NextToken until it is absent."""
    pages = []
    kwargs = {"AutoScalingGroupName": name, "MaxRecords": page_size}
    while True:
        page = asg.describe_scaling_activities(**kwargs)
        pages.append(page)
        assert len(pages) <= 10, f"listing of two activities still paging after {len(pages)} pages"
        token = page.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeScalingActivities pages a group's own activities by MaxRecords: a page never exceeds it,
    NextToken passed back reaches every activity exactly once, and the last page carries no NextToken.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeScalingActivities.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _subnet_for(ctx, ec2)
    template = _launch_template(ctx, ec2, ssm)
    group = ctx.unique_name("sim2real-behav-asgpage-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=2,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, group, max(60.0, min(400.0, ctx.time_left() - 10))))

    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=2, HonorCooldown=False)

    # Each launched instance records its own activity; wait until both have settled.
    settled = _wait(
        lambda: asg.describe_scaling_activities(AutoScalingGroupName=group)["Activities"],
        lambda acts: len(acts) == 2 and all(a["StatusCode"] == "Successful" for a in acts),
        max(60.0, ctx.time_left() - 150),
        "two successful launch activities",
    )
    every_id = {a["ActivityId"] for a in settled}
    assert len(every_id) == 2, f"the two activities share an ActivityId: {sorted(every_id)!r}"
    for activity_id in every_id:
        assert _ACTIVITY_ID.match(activity_id), f"ActivityId {activity_id!r} is not a UUID"

    pages = _pages(asg, group, page_size=1)
    sizes = [len(p["Activities"]) for p in pages]
    assert all(size <= 1 for size in sizes), f"a page exceeded MaxRecords 1: page sizes {sizes!r}"
    assert len(pages) >= 2, f"two activities fit on one page of MaxRecords 1: page sizes {sizes!r}"
    assert sizes[0] == 1, f"the first page held {sizes[0]} activities, expected 1 of the 2"
    first_token = pages[0].get("NextToken")
    assert isinstance(first_token, str) and first_token, (
        f"the first page carried NextToken {first_token!r}, expected a token for the rest"
    )
    assert "NextToken" not in pages[-1], (
        f"the last page still carried a NextToken: {pages[-1].get('NextToken')!r}"
    )

    listed = [a["ActivityId"] for p in pages for a in p["Activities"]]
    assert len(listed) == len(set(listed)), f"an activity appeared on two pages: {listed!r}"
    assert set(listed) == every_id, (
        f"the pages listed {sorted(listed)!r}, expected exactly the group's activities {sorted(every_id)!r}"
    )
    for page in pages:
        for activity in page["Activities"]:
            assert activity["AutoScalingGroupName"] == group, (
                f"a page listed an activity of group {activity['AutoScalingGroupName']!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
