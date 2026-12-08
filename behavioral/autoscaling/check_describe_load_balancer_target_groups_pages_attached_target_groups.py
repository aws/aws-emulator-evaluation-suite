"""describe-load-balancer-target-groups-pages-attached-target-groups."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancer-target-groups-pages-attached-target-groups"
GROUP = "pagination"
SERVICES = ["autoscaling"]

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


def _network(ctx, ec2) -> tuple[str, str]:
    """A VPC and one subnet of this check's own, in an available zone."""
    vpc = ec2.create_vpc(
        CidrBlock="10.94.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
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
        VpcId=vpc, CidrBlock="10.94.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    return vpc, subnet


def _target_group(ctx, elbv2, vpc: str, port: int) -> str:
    """An instance-type target group with no load balancer; deleted after the group is gone."""
    name = ctx.unique_name("sim2real-tgpg-")[:32].rstrip("-")
    arn = elbv2.create_target_group(
        Name=name, Protocol="HTTP", Port=port, VpcId=vpc, TargetType="instance", Tags=_TAG
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_gone_ok(lambda: elbv2.delete_target_group(TargetGroupArn=arn), "TargetGroupNotFound"))
    parts = arn.split(":")
    assert parts[:3] == ["arn", parts[1], "elasticloadbalancing"] and parts[5].startswith(
        f"targetgroup/{name}/"
    ), f"CreateTargetGroup returned ARN of shape {arn!r}"
    return arn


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
    """With MaxRecords 1, a group's two attached target groups come back one per page: the first
    page hands a NextToken, passing it back returns the other, none repeats and the last page has
    no token.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")

    vpc, subnet = _network(ctx, ec2)
    arns = sorted([_target_group(ctx, elbv2, vpc, 8081), _target_group(ctx, elbv2, vpc, 8082)])

    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-tgpg-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    group = ctx.unique_name("sim2real-tgpg-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        TargetGroupARNs=arns,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))

    # The unpaged read is the control: both target groups on one page, no continuation.
    whole = _wait_for(
        lambda: asg.describe_load_balancer_target_groups(AutoScalingGroupName=group),
        lambda r: len(r["LoadBalancerTargetGroups"]) == 2,
        "listing of both attached target groups",
        max(30.0, min(120.0, ctx.time_left() - 120)),
    )
    got_whole = sorted(t["LoadBalancerTargetGroupARN"] for t in whole["LoadBalancerTargetGroups"])
    assert got_whole == arns, f"the unpaged read listed {got_whole!r}, expected the two attached"
    assert "NextToken" not in whole, f"the unpaged read carried a NextToken: {whole.get('NextToken')!r}"

    first = asg.describe_load_balancer_target_groups(AutoScalingGroupName=group, MaxRecords=1)
    first_arns = [t["LoadBalancerTargetGroupARN"] for t in first["LoadBalancerTargetGroups"]]
    assert len(first_arns) == 1, f"the first page of MaxRecords 1 held {len(first_arns)} entries"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"the first page held back one entry but had no NextToken: {first!r}"

    second = asg.describe_load_balancer_target_groups(
        AutoScalingGroupName=group, MaxRecords=1, NextToken=token
    )
    second_arns = [t["LoadBalancerTargetGroupARN"] for t in second["LoadBalancerTargetGroups"]]
    assert len(second_arns) == 1, f"the second page of MaxRecords 1 held {len(second_arns)} entries"
    assert second_arns != first_arns, "the second page repeated the first page's target group"
    assert sorted(first_arns + second_arns) == arns, (
        f"the two pages together held {len(first_arns + second_arns)} entries that differ from the attached pair"
    )
    assert "NextToken" not in second, f"the last page still carried a NextToken: {second.get('NextToken')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
