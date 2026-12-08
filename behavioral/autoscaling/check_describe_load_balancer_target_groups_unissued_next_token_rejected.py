"""describe-load-balancer-target-groups-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-load-balancer-target-groups-unissued-next-token-rejected"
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
        CidrBlock="10.95.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}]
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
        VpcId=vpc, CidrBlock="10.95.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    return vpc, subnet


def _target_group(ctx, elbv2, vpc: str, port: int) -> str:
    """An instance-type target group with no load balancer; deleted after the group is gone."""
    name = ctx.unique_name("sim2real-tgnt-")[:32].rstrip("-")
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


def _refusal(call) -> tuple[int, str, str]:
    """``(status, code, message)`` of the error ``call`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


# Base64 of text the service never minted: well-formed, yet no listing issued it.
_UNISSUED = "dG9rZW4tdGhhdC1uby1saXN0aW5nLWlzc3VlZA=="


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeLoadBalancerTargetGroups refuses a NextToken no listing issued with InvalidNextToken,
    while the token its own first page issued returns the remaining attached target group.
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")

    vpc, subnet = _network(ctx, ec2)
    arns = sorted([_target_group(ctx, elbv2, vpc, 8091), _target_group(ctx, elbv2, vpc, 8092)])

    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-tgnt-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))

    group = ctx.unique_name("sim2real-tgnt-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet,
        TargetGroupARNs=arns,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, group))

    _wait_for(
        lambda: asg.describe_load_balancer_target_groups(AutoScalingGroupName=group),
        lambda r: len(r["LoadBalancerTargetGroups"]) == 2,
        "listing of both attached target groups",
        max(30.0, min(120.0, ctx.time_left() - 120)),
    )

    # Positive control: the token the first page issued is accepted and yields the other entry.
    first = asg.describe_load_balancer_target_groups(AutoScalingGroupName=group, MaxRecords=1)
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"the first page of MaxRecords 1 had no NextToken: {first!r}"
    assert token != _UNISSUED, "the service issued exactly the token treated as unissued"
    rest = asg.describe_load_balancer_target_groups(
        AutoScalingGroupName=group, MaxRecords=1, NextToken=token
    )
    seen = sorted(
        t["LoadBalancerTargetGroupARN"]
        for page in (first, rest)
        for t in page["LoadBalancerTargetGroups"]
    )
    assert seen == arns, f"the issued token's pages listed {len(seen)} entries that differ from the attached pair"

    got = _refusal(lambda: asg.describe_load_balancer_target_groups(
        AutoScalingGroupName=group, MaxRecords=1, NextToken=_UNISSUED
    ))
    expected = (400, "InvalidNextToken", f"The token '{_UNISSUED}' is invalid")
    assert got == expected, f"an unissued NextToken was answered with {got!r}"

    # The refusal changed nothing: the group still lists both attachments.
    after = sorted(
        asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0][
            "TargetGroupARNs"
        ]
    )
    assert after == arns, f"after the refused read the group lists {len(after)} target groups, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
