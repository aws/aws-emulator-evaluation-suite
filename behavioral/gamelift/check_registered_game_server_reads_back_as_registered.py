"""registered-game-server-reads-back-as-registered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registered-game-server-reads-back-as-registered"
GROUP = "fleetiq"
SERVICES = ["gamelift"]

_GROUP_WAIT_S = 900.0
_INSTANCE_TYPES = ("c5.large", "m5.large")
_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FLEETIQ_TAG = {"GameLift": "GameServerGroups"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _role_policy() -> str:
    """What FleetIQ needs to run the group's Auto Scaling group and instances."""
    tagged = {"StringEquals": {f"aws:ResourceTag/{k}": v for k, v in _FLEETIQ_TAG.items()}}
    ec2_tagged = {"StringEquals": {f"ec2:ResourceTag/{k}": v for k, v in _FLEETIQ_TAG.items()}}
    scaling = ["CompleteLifecycleAction", "DetachInstances", "EnterStandby", "ResumeProcesses",
               "SetInstanceProtection", "SuspendProcesses", "UpdateAutoScalingGroup"]
    reads = ["autoscaling:DescribeAutoScalingGroups", "ec2:DescribeImages",
             "ec2:DescribeInstances", "ec2:DescribeLaunchTemplateVersions",
             "ec2:DescribeSubnets"]
    hooks = [f"arn:*:sns:*:*:{kind}LifecycleHookTopic-*" for kind in ("Activating", "Terminating")]
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": reads, "Resource": "*"},
        {"Effect": "Allow", "Action": [f"autoscaling:{a}" for a in scaling], "Resource": "*",
         "Condition": tagged},
        {"Effect": "Allow", "Action": "ec2:TerminateInstances", "Resource": "*",
         "Condition": ec2_tagged},
        {"Effect": "Allow", "Action": "sns:Publish", "Resource": hooks},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/GameLift"}}},
    ]})


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _zone_for_types(ec2) -> str:
    """An available zone offering every instance type the group may launch."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    for itype in _INSTANCE_TYPES:
        zones &= {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    assert zones, f"no available zone in this region offers all of {_INSTANCE_TYPES!r}"
    return sorted(zones)[0]


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name}]}]


def _group_gone(gl, name: str, budget_s: float) -> None:
    """FORCE_DELETE the game server group, then poll until it reads absent or DELETED."""
    try:
        gl.delete_game_server_group(GameServerGroupName=name, DeleteOption="FORCE_DELETE")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = gl.describe_game_server_group(
                GameServerGroupName=name)["GameServerGroup"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return
        if status == "DELETED":
            return
        assert time.monotonic() < deadline, f"group {name} still {status!r} after {budget_s}s"
        time.sleep(2)


def _instances_gone(ec2, name: str, budget_s: float) -> None:
    """Poll until no instance carrying this check's tag is still running or stopping."""
    deadline = time.monotonic() + budget_s
    while True:
        live = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
            {"Name": "tag:sim2real", "Values": [name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "shutting-down", "stopping", "stopped"]},
        ])["Reservations"] for i in r["Instances"]]
        if not live:
            return
        assert time.monotonic() < deadline, f"instances {live!r} still up after {budget_s}s"
        time.sleep(2)


def _active_group_instance(ctx, gl, ec2, iam, ssm, name: str) -> str:
    """Build an ACTIVE one-instance game server group; return the id of its ACTIVE instance."""
    role = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": name}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": ["gamelift.amazonaws.com", "autoscaling.amazonaws.com"]},
        }]}),
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="fleetiq-group", PolicyDocument=_role_policy())

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_labels("vpc", name))
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.1.0/24",
                               AvailabilityZone=_zone_for_types(ec2),
                               TagSpecifications=_labels("subnet", name))
    subnet_id = subnet["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    image = ssm.get_parameter(Name=_AL2023)["Parameter"]["Value"]
    lt = ec2.create_launch_template(
        LaunchTemplateName=name, TagSpecifications=_labels("launch-template", name),
        LaunchTemplateData={"ImageId": image, "TagSpecifications": [
            *_labels("instance", name), *_labels("volume", name)]},
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                             "InvalidLaunchTemplateId.NotFound"))
    # Runs after the group's delete and before the subnet's: its instances must end first.
    ctx.on_cleanup(lambda: _instances_gone(ec2, name, _cap(ctx, _GROUP_WAIT_S)))

    # Registered before the create, so a create that lands but raises is still removed.
    ctx.on_cleanup(lambda: _group_gone(gl, name, _cap(ctx, _GROUP_WAIT_S)))
    for attempt in range(8):
        try:
            gl.create_game_server_group(
                GameServerGroupName=name, RoleArn=role["Arn"], MinSize=1, MaxSize=1,
                LaunchTemplate={"LaunchTemplateId": lt, "Version": "1"},
                InstanceDefinitions=[{"InstanceType": t} for t in _INSTANCE_TYPES],
                BalancingStrategy="ON_DEMAND_ONLY", GameServerProtectionPolicy="NO_PROTECTION",
                VpcSubnets=[subnet_id], Tags=[{"Key": "sim2real", "Value": name}],
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "InvalidRequestException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    deadline = time.monotonic() + _cap(ctx, _GROUP_WAIT_S)
    while True:
        group = gl.describe_game_server_group(GameServerGroupName=name)["GameServerGroup"]
        if group["Status"] in ("ACTIVE", "ERROR"):
            break
        assert time.monotonic() < deadline, f"group still {group['Status']!r} at the deadline"
        time.sleep(2)
    assert group["Status"] == "ACTIVE", (
        f"group settled {group['Status']!r}: {group.get('StatusReason')!r}"
    )
    while True:
        rows = gl.describe_game_server_instances(GameServerGroupName=name)["GameServerInstances"]
        active = sorted(r["InstanceId"] for r in rows if r.get("InstanceStatus") == "ACTIVE")
        if active:
            return active[0]
        assert time.monotonic() < deadline, f"no ACTIVE group instance at the deadline: {rows!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A game server registered on its group's instance reads back AVAILABLE with each value given,
    a second registration of its id answers ConflictException, and once deregistered it is not found.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_RegisterGameServer.html
    """
    gl = ctx.client("gamelift")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-gsreg-")
    instance_id = _active_group_instance(
        ctx, gl, ec2, ctx.client("iam"), ctx.client("ssm"), name)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), (
        f"DescribeGameServerInstances returned InstanceId {instance_id!r}, not an EC2 instance id"
    )

    server_id = f"{name}-srv"
    sent = {
        "GameServerGroupName": name, "GameServerId": server_id, "InstanceId": instance_id,
        "ConnectionInfo": "198.51.100.7:7777", "GameServerData": '{"map":"harbor","mode":"duel"}',
    }
    ctx.on_cleanup(_teardown(lambda: gl.deregister_game_server(
        GameServerGroupName=name, GameServerId=server_id), "NotFoundException"))
    registered = gl.register_game_server(**sent)["GameServer"]

    deadline = time.monotonic() + 60.0
    while True:  # a registration just made may take a moment to read back
        try:
            described = gl.describe_game_server(
                GameServerGroupName=name, GameServerId=server_id)["GameServer"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            assert time.monotonic() < deadline, "the registered game server never describes"
            time.sleep(2)
    differ = {k: (v, described.get(k)) for k, v in sent.items() if described.get(k) != v}
    assert not differ, f"DescribeGameServer differs from the registration: {differ!r}"
    assert described["UtilizationStatus"] == "AVAILABLE", (
        f"a new registration reads {described['UtilizationStatus']!r}, not AVAILABLE"
    )
    assert "ClaimStatus" not in described, f"an unclaimed server reads {described!r}"
    group_arn = gl.describe_game_server_group(
        GameServerGroupName=name)["GameServerGroup"]["GameServerGroupArn"]
    group_form = (rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                  rf":gameservergroup/{re.escape(name)}")
    assert re.fullmatch(group_form, group_arn), (
        f"DescribeGameServerGroup returned GameServerGroupArn {group_arn!r}, not this group's ARN"
    )
    assert (described["GameServerGroupArn"], described["RegistrationTime"]) == (
        group_arn, registered["RegistrationTime"]), f"described {described!r}"

    again = dict(sent, ConnectionInfo="198.51.100.8:7778")
    got = _refusal(lambda: gl.register_game_server(**again))
    partition = group_arn.split(":")[1]
    server_arn = (f"arn:{partition}:gamelift:{ctx.region}:{ctx.account}:gameserver/"
                  f"gameservergroup-{name}/gameserver-{server_id}")
    assert got == ("ConflictException", f"Game Server {server_arn} already exists"), (
        f"registering the id a second time gave {got!r}"
    )
    kept = gl.describe_game_server(GameServerGroupName=name, GameServerId=server_id)["GameServer"]
    assert kept["ConnectionInfo"] == sent["ConnectionInfo"], (
        f"the refused registration changed ConnectionInfo to {kept['ConnectionInfo']!r}"
    )

    gl.deregister_game_server(GameServerGroupName=name, GameServerId=server_id)
    deadline = time.monotonic() + 60.0
    while True:
        try:
            gl.describe_game_server(GameServerGroupName=name, GameServerId=server_id)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, "the deregistered game server still describes"
        time.sleep(2)
    assert got == ("NotFoundException", f"Game Server {server_arn} does not exist in account"), (
        f"describing the deregistered game server gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
