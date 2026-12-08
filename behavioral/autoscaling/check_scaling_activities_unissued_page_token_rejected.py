"""scaling-activities-unissued-page-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-activities-unissued-page-token-rejected"
GROUP = "pagination-rejected"
SERVICES = ["autoscaling"]

_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ACTIVITY_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_UNISSUED_TOKENS = ("never-issued-page-token", "00000000-0000-4000-8000-000000000000")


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
    name = ctx.unique_name("sim2real-behav-asgtoken-lt-")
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


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeScalingActivities refuses a NextToken it never issued with InvalidNextToken naming it,
    while the token it issued for the same group listing still returns the rest of the activities.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribeScalingActivities.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _subnet_for(ctx, ec2)
    template = _launch_template(ctx, ec2, ssm)
    group = ctx.unique_name("sim2real-behav-asgtoken-")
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
    settled = _wait(
        lambda: asg.describe_scaling_activities(AutoScalingGroupName=group)["Activities"],
        lambda acts: len(acts) == 2 and all(a["StatusCode"] == "Successful" for a in acts),
        max(60.0, ctx.time_left() - 150),
        "two successful launch activities",
    )
    every_id = {a["ActivityId"] for a in settled}
    for activity_id in every_id:
        assert _ACTIVITY_ID.match(activity_id), f"ActivityId {activity_id!r} is not a UUID"

    first = asg.describe_scaling_activities(AutoScalingGroupName=group, MaxRecords=1)
    issued = first.get("NextToken")
    assert isinstance(issued, str) and issued, f"the first page of 1 of 2 carried NextToken {issued!r}"
    first_ids = [a["ActivityId"] for a in first["Activities"]]

    def _rest(token: str) -> list[str]:
        page = asg.describe_scaling_activities(AutoScalingGroupName=group, MaxRecords=1, NextToken=token)
        return [a["ActivityId"] for a in page["Activities"]]

    control = _rest(issued)
    assert set(first_ids + control) == every_id and len(first_ids + control) == 2, (
        f"the issued token led to {control!r} after {first_ids!r}, expected the other of {sorted(every_id)!r}"
    )

    for token in _UNISSUED_TOKENS:
        code, message, status = _refusal(lambda t=token: _rest(t))
        assert (code, status) == ("InvalidNextToken", 400), (
            f"an unissued NextToken {token!r} answered {code!r} with HTTP {status!r}"
        )
        # Graded by template: the refused token is the only run-specific part of the message.
        assert token in message, f"the InvalidNextToken message {message!r} does not name the token"
        assert message.startswith("The token '") and message.endswith("' was invalid"), (
            f"the InvalidNextToken message {message!r} is not \"The token '<token>' was invalid\""
        )
        assert message[len("The token '"):-len("' was invalid")] == token, (
            f"the InvalidNextToken message {message!r} names something other than the token sent"
        )

    after = asg.describe_scaling_activities(AutoScalingGroupName=group)["Activities"]
    assert {a["ActivityId"] for a in after} == every_id, (
        f"the refused calls changed the listing to {sorted(a['ActivityId'] for a in after)!r}"
    )
    again = _rest(issued)
    assert again == control, f"the issued token now leads to {again!r}, before {control!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
