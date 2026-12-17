"""game-server-group-with-one-instance-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "game-server-group-with-one-instance-type-rejected"
GROUP = "fleetiq"
SERVICES = ["autoscaling", "ec2", "gamelift"]

_TYPES = ["c5.large", "m5.large"]
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": ["autoscaling.amazonaws.com", "gamelift.amazonaws.com"]},
        "Action": "sts:AssumeRole",
    }],
}
# The permissions FleetIQ documents for managing the group's instances and Auto Scaling group.
_PERMISSIONS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadFleet",
            "Effect": "Allow",
            "Action": [
                "autoscaling:DescribeAutoScalingGroups",
                "ec2:DescribeImages",
                "ec2:DescribeInstances",
                "ec2:DescribeLaunchTemplateVersions",
                "ec2:DescribeSubnets",
            ],
            "Resource": "*",
        },
        {
            "Sid": "ManageTaggedGroup",
            "Effect": "Allow",
            "Action": [
                "autoscaling:CompleteLifecycleAction",
                "autoscaling:DetachInstances",
                "autoscaling:EnterStandby",
                "autoscaling:ResumeProcesses",
                "autoscaling:SetInstanceProtection",
                "autoscaling:SuspendProcesses",
                "autoscaling:UpdateAutoScalingGroup",
            ],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:ResourceTag/GameLift": "GameServerGroups"}},
        },
        {
            "Sid": "EndTaggedInstances",
            "Effect": "Allow",
            "Action": "ec2:TerminateInstances",
            "Resource": "*",
            "Condition": {"StringEquals": {"ec2:ResourceTag/GameLift": "GameServerGroups"}},
        },
        {
            "Sid": "LifecycleTopics",
            "Effect": "Allow",
            "Action": "sns:Publish",
            "Resource": [
                "arn:aws:sns:*:*:ActivatingLifecycleHookTopic-*",
                "arn:aws:sns:*:*:TerminatingLifecycleHookTopic-*",
            ],
        },
        {
            "Sid": "GroupMetrics",
            "Effect": "Allow",
            "Action": "cloudwatch:PutMetricData",
            "Resource": "*",
            "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/GameLift"}},
        },
    ],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _group_status(gl, name: str):
    """The group's Status, or None once GameLift no longer finds it."""
    try:
        return gl.describe_game_server_group(GameServerGroupName=name)["GameServerGroup"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _asgs(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _wait_group_gone(gl, asg, name: str, asg_name, budget_s: float) -> None:
    """Poll until the group reads absent or DELETED, then until its Auto Scaling group is gone."""
    deadline = time.monotonic() + budget_s
    while _group_status(gl, name) not in (None, "DELETED"):
        if time.monotonic() > deadline:
            raise AssertionError(f"game server group {name!r} still present after {budget_s}s")
        time.sleep(2)
    while asg_name and _asgs(asg, asg_name):
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {asg_name!r} still present after {budget_s}s")
        time.sleep(2)


def _delete_group(gl, asg, name: str, asg_name, budget_s: float) -> None:
    try:
        gl.delete_game_server_group(GameServerGroupName=name, DeleteOption="FORCE_DELETE")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _wait_group_gone(gl, asg, name, asg_name, budget_s)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _zone(ec2) -> str:
    """An available zone that offers every instance type the group lists."""
    offered = None
    for itype in _TYPES:
        here = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
        offered = here if offered is None else offered & here
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers all of {_TYPES!r}"
    return usable[0]


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _listed(gl, name: str) -> bool:
    pages = gl.get_paginator("list_game_server_groups").paginate()
    return any(g["GameServerGroupName"] == name for p in pages for g in p["GameServerGroups"])


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                             {"Key": "Name", "Value": name}]}]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGameServerGroup refuses a single instance type with InvalidRequestException and
    creates no group, while the same request listing two types builds the Auto Scaling group.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_CreateGameServerGroup.html
    """
    ec2 = ctx.client("ec2")
    gl = ctx.client("gamelift")
    # Client-side validation would stop the one-entry list before it reaches GameLift.
    gl_raw = ctx.client("gamelift", config=Config(parameter_validation=False))
    asg = ctx.client("autoscaling")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-gsg-")

    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="fleetiq", PolicyDocument=json.dumps(_PERMISSIONS))

    vpc = ec2.create_vpc(CidrBlock="10.84.0.0/16",
                         TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.84.8.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"ImageId": image},
        TagSpecifications=_tag_spec("launch-template", name),
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template),
                             "InvalidLaunchTemplateId.NotFound"))

    def create(types):
        return gl_raw.create_game_server_group(
            GameServerGroupName=name, RoleArn=role["Arn"], MinSize=0, MaxSize=1,
            LaunchTemplate={"LaunchTemplateId": template, "Version": "1"},
            InstanceDefinitions=[{"InstanceType": t} for t in types],
            BalancingStrategy="ON_DEMAND_ONLY", GameServerProtectionPolicy="NO_PROTECTION",
            VpcSubnets=[subnet], Tags=[{"Key": "sim2real", "Value": name}],
        )

    ctx.on_cleanup(lambda: _delete_group(gl, asg, name, None, _cap(ctx, 900.0)))
    got = _refusal(lambda: create(_TYPES[:1]))
    want = ("InvalidRequestException", "1 validation error detected: Value at "
            "'instanceDefinitions' failed to satisfy constraint: Member must have length "
            "greater than or equal to 2")
    assert got == want, f"one instance type: expected {want!r}, got {got!r}"
    assert _group_status(gl, name) is None, "the refused request left a game server group behind"
    assert not _listed(gl, name), "ListGameServerGroups shows the refused group"

    group = create(_TYPES)["GameServerGroup"]
    assert group["GameServerGroupName"] == name, f"create echoed {group['GameServerGroupName']!r}"
    deadline = time.monotonic() + _cap(ctx, 900.0)
    while group["Status"] not in ("ACTIVE", "ERROR"):
        assert time.monotonic() < deadline, f"group still {group['Status']!r} at the deadline"
        time.sleep(2)
        group = gl.describe_game_server_group(GameServerGroupName=name)["GameServerGroup"]
    assert group["Status"] == "ACTIVE", (
        f"group reached {group['Status']!r}, expected ACTIVE; reason {group.get('StatusReason')!r}"
    )
    asg_arn = group["AutoScalingGroupArn"]
    _, sep, asg_name = asg_arn.partition(":autoScalingGroupName/")
    assert sep and asg_name, f"AutoScalingGroupArn {asg_arn!r} has no name"
    ctx.on_cleanup(lambda: _delete_group(gl, asg, name, asg_name, _cap(ctx, 900.0)))
    overrides = sorted(o["InstanceType"] for g in _asgs(asg, asg_name)
                       for o in g.get("MixedInstancesPolicy", {}).get("LaunchTemplate", {})
                       .get("Overrides", []))
    assert overrides == sorted(_TYPES), f"the accepted group's overrides read {overrides!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
