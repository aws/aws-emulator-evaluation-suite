"""attach-eleven-target-groups-in-one-call-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-eleven-target-groups-in-one-call-rejected"
GROUP = "load-balancing"
SERVICES = ["autoscaling"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_PER_CALL = 10


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _first_zone(ctx, ec2, itype: str) -> str:
    """An available zone of the Region that offers ``itype``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone in {ctx.region} offers {itype}"
    return zones[0]


def _groups_named(asg, name: str) -> list[dict]:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_group(asg, name: str) -> None:
    """Force-delete the group and wait until a describe no longer returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        message = exc.response["Error"]["Message"]
        if not (exc.response["Error"]["Code"] == "ValidationError" and "not found" in message):
            raise
    deadline = time.monotonic() + 300
    while _groups_named(asg, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 300 s after its delete")
        time.sleep(2)


def _attached(asg, name: str) -> dict[str, str]:
    """Target group ARN -> attachment state, as the group reports it across every page."""
    states: dict[str, str] = {}
    token = None
    while True:
        kwargs = {"AutoScalingGroupName": name}
        if token:
            kwargs["NextToken"] = token
        page = asg.describe_load_balancer_target_groups(**kwargs)
        states.update(
            {t["LoadBalancerTargetGroupARN"]: t["State"] for t in page["LoadBalancerTargetGroups"]}
        )
        token = page.get("NextToken")
        if not token:
            return states


def _settled_on(asg, name: str, want: set[str]) -> dict[str, str]:
    """Poll until exactly ``want`` is attached and none of it is still being added."""
    deadline = time.monotonic() + 180
    while True:
        seen = _attached(asg, name)
        if set(seen) == want and all(s in ("Added", "InService") for s in seen.values()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"group reports {len(seen)} target groups in states "
                f"{sorted(set(seen.values()))!r}; expected {len(want)} settled, "
                f"{len(set(seen) & want)} of them present"
            )
        time.sleep(2)


def _attach(asg, name: str, arns: list[str], step: str) -> None:
    """Attach ``arns``; a refusal fails the check naming the step and AWS's answer."""
    try:
        asg.attach_load_balancer_target_groups(AutoScalingGroupName=name, TargetGroupARNs=arns)
    except ClientError as exc:
        raise AssertionError(f"{step}: attaching {len(arns)} target groups was refused: "
                             f"{exc.response['Error']!r}") from exc


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AttachLoadBalancerTargetGroups takes at most 10 target groups per call: 11 at once are
    refused with nothing attached, while 10 attach and, once settled, an 11th attaches too.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_AttachLoadBalancerTargetGroups.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    ssm = ctx.client("ssm")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.92.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.92.8.0/24",
        AvailabilityZone=_first_zone(ctx, ec2, "t3.micro"),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )

    stem = ctx.unique_name("sim2real-tg")
    target_groups: list[str] = []
    for i in range(_PER_CALL + 1):
        arn = elbv2.create_target_group(
            Name=f"{stem}-{i:02d}",
            Protocol="HTTP",
            Port=8080,
            VpcId=vpc_id,
            TargetType="instance",
            Tags=_LABEL,
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(
            _swallow_missing(
                lambda a=arn: elbv2.delete_target_group(TargetGroupArn=a), "TargetGroupNotFound"
            )
        )
        target_groups.append(arn)

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-tglt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _LABEL}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _swallow_missing(
            lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-tgasg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=subnet_id,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, group))

    refused = _refusal(
        lambda: asg.attach_load_balancer_target_groups(
            AutoScalingGroupName=group, TargetGroupARNs=target_groups
        )
    )
    assert refused == (
        "ValidationError",
        f"Trying to update too many Load Balancers/Target Groups at once. The limit is {_PER_CALL}",
    ), (
        f"attaching {len(target_groups)} target groups in one call answered {refused!r}"
    )
    after_refusal = _attached(asg, group)
    assert after_refusal == {}, (
        f"the refused call left {len(after_refusal)} target groups attached"
    )

    _attach(asg, group, target_groups[:_PER_CALL], "a call at the limit")
    _settled_on(asg, group, set(target_groups[:_PER_CALL]))

    _attach(asg, group, target_groups[_PER_CALL:], "a later call adding one more")
    _settled_on(asg, group, set(target_groups))

    listed = _groups_named(asg, group)[0]["TargetGroupARNs"]
    assert sorted(listed) == sorted(target_groups), (
        f"DescribeAutoScalingGroups lists {len(listed)} target groups, expected all "
        f"{len(target_groups)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
