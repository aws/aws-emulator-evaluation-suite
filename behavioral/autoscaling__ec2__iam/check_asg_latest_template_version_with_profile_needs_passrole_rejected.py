"""asg-latest-template-version-with-profile-needs-passrole-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asg-latest-template-version-with-profile-needs-passrole-rejected"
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
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoScalingGroup checks iam:PassRole against the template version $Latest resolves to:
    a caller without it may use $Default (no profile) but is refused $Latest (a profile) until granted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    asc = ctx.client("autoscaling")
    sts = ctx.client("sts")

    subnet = _network(ctx, ec2)
    profile_arn, instance_role_arn = _instance_profile(ctx, iam, ctx.unique_name("sim2real-xsvc-inst-"))

    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    lt = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"IamInstanceProfile": {"Arn": profile_arn}},
    )["LaunchTemplateVersion"]
    assert v2["VersionNumber"] == 2 and v2["DefaultVersion"] is False, (
        f"the profile-bearing version came back as number {v2['VersionNumber']!r}, "
        f"default {v2['DefaultVersion']!r}; expected 2 and not default"
    )
    versions = {v["VersionNumber"]: v for v in ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["$Default", "$Latest"])["LaunchTemplateVersions"]}
    assert sorted(versions) == [1, 2], f"$Default and $Latest resolve to versions {sorted(versions)!r}"
    assert "IamInstanceProfile" not in versions[1]["LaunchTemplateData"], (
        f"version 1 carries a profile: {versions[1]['LaunchTemplateData']!r}"
    )

    common = {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
              "Tags": [dict(_TAG[0], PropagateAtLaunch=False)]}

    # An authorized caller can launch through version 2; this also waits out profile visibility.
    twin = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, twin))
    _retry(lambda: asc.create_auto_scaling_group(
        AutoScalingGroupName=twin, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        **common), _profile_not_visible, "the authorized $Latest group")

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

    # Positive control: the same caller, the same template, its profile-free default version.
    allowed = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, allowed))
    _retry(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=allowed, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Default"},
        **common), _denied, "the caller's $Default group")
    got = [g["LaunchTemplate"] for g in _group(asc, allowed)]
    assert got == [{"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "$Default"}], (
        f"the caller's $Default group describes its template as {got!r}"
    )

    refused = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, refused))
    code, message = _refusal(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=refused, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        **common))
    expected = ("AccessDenied", f"You are not authorized to use launch template: {lt_id}")
    assert (code, message) == expected, (
        f"$Latest without iam:PassRole answered {(code, message)!r}, expected {expected!r}"
    )
    assert _group(asc, refused) == [], f"the refused create left group {refused!r} behind"

    # Restore: grant only the PassRole for the profile's role; the identical call now succeeds.
    _put_policy(ctx, iam, caller_role, "pass", [{
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}])
    _retry(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=refused, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        **common), _denied, "the caller's $Latest group after the grant")
    got = [g["LaunchTemplate"] for g in _group(asc, refused)]
    assert got == [{"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "$Latest"}], (
        f"after the PassRole grant the $Latest group describes its template as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
