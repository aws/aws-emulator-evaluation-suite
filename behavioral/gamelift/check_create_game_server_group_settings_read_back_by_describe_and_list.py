"""create-game-server-group-settings-read-back-by-describe-and-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-game-server-group-settings-read-back-by-describe-and-list"
GROUP = "fleetiq"
SERVICES = ["gamelift"]

_SIZES = [{"InstanceType": "c5.large", "WeightedCapacity": "1"},
          {"InstanceType": "m5.large", "WeightedCapacity": "2"}]
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": ["gamelift.amazonaws.com", "autoscaling.amazonaws.com"]}}],
}
# What FleetIQ needs to run and wind down the Auto Scaling group it builds for the game server group.
_ALLOW = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "autoscaling:DescribeAutoScalingGroups", "ec2:DescribeImages", "ec2:DescribeInstances",
            "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeSubnets"]},
        {"Effect": "Allow", "Resource": "*",
         "Condition": {"StringEquals": {"aws:ResourceTag/GameLift": "GameServerGroups"}},
         "Action": [
             "autoscaling:CompleteLifecycleAction", "autoscaling:DetachInstances",
             "autoscaling:EnterStandby", "autoscaling:ResumeProcesses",
             "autoscaling:SetInstanceProtection", "autoscaling:SuspendProcesses",
             "autoscaling:UpdateAutoScalingGroup"]},
        {"Effect": "Allow", "Resource": "*", "Action": "ec2:TerminateInstances",
         "Condition": {"StringEquals": {"ec2:ResourceTag/GameLift": "GameServerGroups"}}},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": [
            "arn:aws:sns:*:*:ActivatingLifecycleHookTopic-*",
            "arn:aws:sns:*:*:TerminatingLifecycleHookTopic-*"]},
        {"Effect": "Allow", "Resource": "*", "Action": "cloudwatch:PutMetricData",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/GameLift"}}},
    ],
}
# FleetIQ builds and removes an Auto Scaling group behind the game server group, which takes minutes.
_ACTIVE_WAIT_S = 900.0
_REMOVE_WAIT_S = 900.0
_SETTINGS = ("GameServerGroupName", "GameServerGroupArn", "RoleArn", "InstanceDefinitions",
             "BalancingStrategy", "GameServerProtectionPolicy")


def _teardown(undo, *not_found: str):
    """Run ``undo``; a refusal other than the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ok, budget_s: float, label: str):
    """Read until ``ok`` holds, sleeping at most 2 s between reads; raise at the deadline."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2.0)


def _status(gl, name: str):
    """The group's Status, or None once GameLift no longer finds it."""
    try:
        return gl.describe_game_server_group(GameServerGroupName=name)["GameServerGroup"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _scaling_groups(scaling, arn_box: list) -> list:
    if not arn_box:
        return []
    asg_name = arn_box[0].rsplit(":autoScalingGroupName/", 1)[-1]
    return scaling.describe_auto_scaling_groups(AutoScalingGroupNames=[asg_name])["AutoScalingGroups"]


def _remove_group(gl, scaling, name: str, arn_box: list) -> None:
    """Force-delete the group, then wait for it and its Auto Scaling group to be gone."""
    try:
        gl.delete_game_server_group(GameServerGroupName=name, DeleteOption="FORCE_DELETE")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _wait_for(lambda: _status(gl, name), lambda s: s in (None, "DELETED"), _REMOVE_WAIT_S,
              "game server group deleted")
    _wait_for(lambda: _scaling_groups(scaling, arn_box), lambda rows: rows == [], _REMOVE_WAIT_S,
              "Auto Scaling group of the game server group deleted")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _zone(ec2) -> str:
    """An available zone offering both instance types of the group."""
    offered = None
    for size in _SIZES:
        rows = ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [size["InstanceType"]]}],
        )["InstanceTypeOfferings"]
        here = {r["Location"] for r in rows}
        offered = here if offered is None else offered & here
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers both of {[s['InstanceType'] for s in _SIZES]!r}"
    return zones[0]


def _listed(ctx, gl, name: str) -> list:
    """ListGameServerGroups items named ``name``, paged to the last token."""
    found, token = [], None
    while (ctx.time_left() or 900.0) > 60.0:
        page = gl.list_game_server_groups(**({"NextToken": token} if token else {}))
        found.extend(g for g in page["GameServerGroups"] if g["GameServerGroupName"] == name)
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListGameServerGroups still paging when the check ran out of time")


def _view(group: dict) -> dict:
    return {k: group.get(k) for k in _SETTINGS}


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The role, weighted instance definitions, balancing strategy and protection policy given to
    CreateGameServerGroup read back by name, by ARN and from ListGameServerGroups once ACTIVE;
    after a forced delete the group is not found when described and no longer lists.
    """
    gl = ctx.client("gamelift")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    scaling = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-gsg-read-")

    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"CreateRole answered an Arn {role_arn!r} that does not name the role in this account"
    )
    iam.put_role_policy(RoleName=name, PolicyName="fleetiq-group", PolicyDocument=json.dumps(_ALLOW))

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.8.0/24", AvailabilityZone=_zone(ec2),
                               TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    image = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    template = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"ImageId": image},
        TagSpecifications=_labels("launch-template", name),
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template),
                             "InvalidLaunchTemplateId.NotFound"))

    # fixed-wait: a new role exposes no condition that says GameLift can assume it yet.
    time.sleep(10)
    asg_arn: list = []
    created = None
    for attempt in range(6):
        try:
            created = gl.create_game_server_group(
                GameServerGroupName=name, RoleArn=role_arn, MinSize=0, MaxSize=1,
                LaunchTemplate={"LaunchTemplateId": template, "Version": "1"},
                InstanceDefinitions=_SIZES, BalancingStrategy="ON_DEMAND_ONLY",
                GameServerProtectionPolicy="FULL_PROTECTION", VpcSubnets=[subnet],
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["GameServerGroup"]
            break
        except ClientError as exc:
            # Only a refusal naming the new role is a propagation wait; anything else is the answer.
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "role" not in err["Message"].lower() or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(lambda: _remove_group(gl, scaling, name, asg_arn))
    group_arn = created["GameServerGroupArn"]
    assert group_arn.startswith("arn:") and group_arn.endswith(
        f":gamelift:{ctx.region}:{ctx.account}:gameservergroup/{name}"
    ), f"GameServerGroupArn {group_arn!r} does not name the group in this account and Region"
    wanted = {"GameServerGroupName": name, "GameServerGroupArn": group_arn, "RoleArn": role_arn,
              "InstanceDefinitions": _SIZES, "BalancingStrategy": "ON_DEMAND_ONLY",
              "GameServerProtectionPolicy": "FULL_PROTECTION"}
    assert _view(created) == wanted, f"CreateGameServerGroup answered {_view(created)!r}, sent {wanted!r}"

    def read_group() -> dict:
        seen = gl.describe_game_server_group(GameServerGroupName=name)["GameServerGroup"]
        if seen.get("AutoScalingGroupArn") and not asg_arn:
            asg_arn.append(seen["AutoScalingGroupArn"])
            shape = (rf"arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}"
                     r":autoScalingGroup:[^:]+:autoScalingGroupName/.+")
            assert re.fullmatch(shape, asg_arn[0]), (
                f"AutoScalingGroupArn {asg_arn[0]!r} does not name an Auto Scaling group in this account"
            )
        assert seen["Status"] != "ERROR", f"the group ended in ERROR: {seen.get('StatusReason')!r}"
        return seen

    group = _wait_for(read_group, lambda g: g["Status"] == "ACTIVE", _ACTIVE_WAIT_S, "group ACTIVE")
    assert _view(group) == wanted, f"DescribeGameServerGroup by name read {_view(group)!r}"
    by_arn = gl.describe_game_server_group(GameServerGroupName=group_arn)["GameServerGroup"]
    assert _view(by_arn) == wanted, f"DescribeGameServerGroup by ARN read {_view(by_arn)!r}"

    listed = _wait_for(lambda: _listed(ctx, gl, name), lambda rows: len(rows) > 0, 60.0, "group listed")
    assert [_view(g) for g in listed] == [wanted], f"ListGameServerGroups read {[_view(g) for g in listed]!r}"
    assert listed[0]["Status"] == "ACTIVE", f"the listed group reads Status {listed[0]['Status']!r}"

    _remove_group(gl, scaling, name, asg_arn)
    _wait_for(lambda: _status(gl, name), lambda s: s is None,
              min(300.0, max(10.0, (ctx.time_left() or 900.0) - 60.0)), "deleted group stops describing")
    try:
        answer = gl.describe_game_server_group(GameServerGroupName=name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"DescribeGameServerGroup after the forced delete answered {answer!r}")
    assert got == ("NotFoundException", f"Game server group {group_arn} does not exists on account"), (
        f"DescribeGameServerGroup after the forced delete answered {got!r}"
    )
    after = [g.get("Status") for g in _listed(ctx, gl, name)]
    assert after == [], f"after a forced delete ListGameServerGroups reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
