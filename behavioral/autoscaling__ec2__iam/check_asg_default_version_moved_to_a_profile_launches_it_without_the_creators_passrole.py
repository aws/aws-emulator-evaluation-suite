"""asg-default-version-moved-to-a-profile-launches-it-without-the-creators-passrole."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asg-default-version-moved-to-a-profile-launches-it-without-the-creators-passrole"
GROUP = "permission-chain"
SERVICES = ["autoscaling", "ec2", "iam"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _retry(fn, retry_on, what: str, attempts: int = 10):
    """Call ``fn`` until it stops raising a ClientError ``retry_on`` accepts (IAM propagation)."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if not retry_on(exc) or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"{what} never succeeded")


def _denied(exc: ClientError) -> bool:
    return exc.response["Error"]["Code"] == "AccessDenied"


def _profile_not_visible(exc: ClientError) -> bool:
    err = exc.response["Error"]
    return err["Code"] == "ValidationError" and "Invalid IAM Instance Profile" in err.get("Message", "")


def _network(ctx, ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _role(ctx, iam, name: str, principal: dict) -> str:
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _put_policy(ctx, iam, role: str, policy: str, statements: list) -> None:
    doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                             "NoSuchEntity"))


def _instance_profile(ctx, iam, name: str) -> tuple[str, str]:
    """An instance profile holding its own EC2 role: ``(profile_arn, role_arn)``."""
    role_arn = _role(ctx, iam, name, {"Service": "ec2.amazonaws.com"})
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=_TAG)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return arn, role_arn


def _delete_group(asc, name: str) -> None:
    """Force-delete the group and wait until Auto Scaling no longer describes it."""
    try:
        asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err.get("Message", "")):
            raise
    deadline = time.monotonic() + 300
    while asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"Auto Scaling group {name} still described after 300 s")
        time.sleep(2)


def _group(asc, name: str) -> list:
    return asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _wait_instances_gone(ec2, ids: list) -> None:
    """Wait until every instance the group launched is terminated."""
    if ids:
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _launched(asc, name: str, budget_s: float) -> dict:
    """The group's one instance once Auto Scaling reports its id."""
    deadline = time.monotonic() + budget_s
    while True:
        instances = _group(asc, name)[0]["Instances"]
        if instances:
            return instances[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} launched no instance within {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group on $Default follows the default to a profile-bearing version and launches with that
    profile, though its creator lacks iam:PassRole; that caller's next $Default create is refused.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    asc = ctx.client("autoscaling")
    sts = ctx.client("sts")

    subnet = _network(ctx, ec2)
    profile_arn, _ = _instance_profile(ctx, iam, ctx.unique_name("sim2real-xsvc-inst-"))

    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"IamInstanceProfile": {"Arn": profile_arn}})

    common = {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
              "Tags": [dict(_TAG[0], PropagateAtLaunch=True)]}

    # An authorized caller validates version 2, so its profile is usable before anything launches.
    twin = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, twin))
    _retry(lambda: asc.create_auto_scaling_group(
        AutoScalingGroupName=twin, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "2"},
        **common), _profile_not_visible, "the authorized version 2 group")

    caller_role = ctx.unique_name("sim2real-xsvc-caller-")
    caller_arn = _role(ctx, iam, caller_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _put_policy(ctx, iam, caller_role, "launch", [{"Effect": "Allow", "Resource": "*", "Action": [
        "autoscaling:CreateAutoScalingGroup", "autoscaling:CreateOrUpdateTags",
        "ec2:RunInstances", "ec2:CreateTags", "ec2:Describe*", "ssm:GetParameters"]}])
    creds = _retry(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName="asg-caller")[
        "Credentials"], _denied, "assuming the caller role")
    caller = ctx.client("autoscaling", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    group = ctx.unique_name("sim2real-xsvc-asg-")
    launched: list = []
    ctx.on_cleanup(lambda: _wait_instances_gone(ec2, launched))
    ctx.on_cleanup(lambda: _delete_group(asc, group))
    _retry(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=group, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Default"},
        **common), _denied, "the caller's $Default group")

    moved = ec2.modify_launch_template(LaunchTemplateId=lt_id, DefaultVersion="2")["LaunchTemplate"]
    assert moved["DefaultVersionNumber"] == 2, (
        f"the template's default version is {moved['DefaultVersionNumber']!r} after the move, expected 2"
    )

    # The group's own launch runs under the service-linked role, not the creator's permissions.
    asc.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=1)
    member = _launched(asc, group, budget_s=300.0)
    launched.append(member["InstanceId"])
    assert member["LaunchTemplate"] == {"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name,
                                        "Version": "2"}, (
        f"the group launched through {member['LaunchTemplate']!r}, expected version 2 of its template"
    )
    reservations = _retry(
        lambda: ec2.describe_instances(InstanceIds=[member["InstanceId"]])["Reservations"],
        lambda exc: exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound",
        "reading the launched instance")
    profile = reservations[0]["Instances"][0].get("IamInstanceProfile", {}).get("Arn")
    assert profile == profile_arn, (
        f"the launched instance carries profile {profile!r}, expected the version 2 profile"
    )

    # The same caller is now checked against the moved default, which names a profile.
    later = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, later))
    code, message = _refusal(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=later, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Default"},
        **common))
    expected = ("AccessDenied", f"You are not authorized to use launch template: {lt_id}")
    assert (code, message) == expected, (
        f"$Default after the move answered {(code, message)!r}, expected {expected!r}"
    )
    assert _group(asc, later) == [], f"the refused create left group {later!r} behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
