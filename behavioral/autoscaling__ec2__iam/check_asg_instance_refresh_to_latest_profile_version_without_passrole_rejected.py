"""asg-instance-refresh-to-latest-profile-version-without-passrole-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asg-instance-refresh-to-latest-profile-version-without-passrole-rejected"
GROUP = "permission-chain"
SERVICES = ["autoscaling", "ec2", "iam"]

_AL2023 = "al2023-ami-2023.*-kernel-*-x86_64"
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
    vpc = ec2.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.75.1.0/24", AvailabilityZone=zones[0],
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


def _amazon_linux_image(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 image id; a refresh needs a literal ImageId."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [_AL2023]}, {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert images, f"no available Amazon-owned image matches {_AL2023!r}"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _refreshes(asc, group: str) -> list:
    return asc.describe_instance_refreshes(AutoScalingGroupName=group)["InstanceRefreshes"]


def _refresh_succeeded(asc, group: str, refresh_id: str, budget_s: float) -> dict:
    """The refresh once it reports Successful; raises naming the last status otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        found = [r for r in _refreshes(asc, group) if r["InstanceRefreshId"] == refresh_id]
        if found and found[0]["Status"] == "Successful":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"refresh of {group} not Successful within {budget_s:.0f} s: {found!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartInstanceRefresh to a $Latest naming a profile checks the caller's iam:PassRole: refused
    and no refresh starts without it; after a grant the refresh runs and the group moves to $Latest.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    asc = ctx.client("autoscaling")
    sts = ctx.client("sts")

    subnet = _network(ctx, ec2)
    profile_arn, instance_role_arn = _instance_profile(ctx, iam, ctx.unique_name("sim2real-xsvc-inst-"))
    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _amazon_linux_image(ec2), "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={"IamInstanceProfile": {"Arn": profile_arn}})

    common = {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
              "Tags": [dict(_TAG[0], PropagateAtLaunch=False)]}
    # The profile-bearing version is launchable by an authorized caller.
    twin = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, twin))
    _retry(lambda: asc.create_auto_scaling_group(
        AutoScalingGroupName=twin, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "2"},
        **common), _profile_not_visible, "the authorized version 2 group")

    group = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, group))
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        **common)

    caller_role = ctx.unique_name("sim2real-xsvc-caller-")
    caller_arn = _role(ctx, iam, caller_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _put_policy(ctx, iam, caller_role, "refresh", [{"Effect": "Allow", "Resource": "*", "Action": [
        "autoscaling:StartInstanceRefresh", "autoscaling:DescribeInstanceRefreshes",
        "ec2:RunInstances", "ec2:CreateTags", "ec2:Describe*", "ssm:GetParameters"]}])
    creds = _retry(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName="asg-caller")[
        "Credentials"], _denied, "assuming the caller role")
    caller = ctx.client("autoscaling", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    # Positive control on the same session: a read the policy grants answers.
    assert _retry(lambda: caller.describe_instance_refreshes(AutoScalingGroupName=group)[
        "InstanceRefreshes"], _denied, "the caller's refresh listing") == [], (
        f"group {group} lists refreshes before any was started"
    )

    to_latest = {"LaunchTemplate": {"LaunchTemplateId": lt_id, "Version": "$Latest"}}
    code, message = _refusal(lambda: caller.start_instance_refresh(
        AutoScalingGroupName=group, DesiredConfiguration=to_latest))
    expected = ("AccessDenied", f"You are not authorized to use launch template: {lt_id}")
    assert (code, message) == expected, (
        f"a refresh to $Latest without iam:PassRole answered {(code, message)!r}, expected {expected!r}"
    )
    assert _refreshes(asc, group) == [], f"the refused refresh left {_refreshes(asc, group)!r}"
    on_one = {"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "1"}
    got = [g["LaunchTemplate"] for g in _group(asc, group)]
    assert got == [on_one], f"the refused refresh changed the group's template to {got!r}"

    # Restore: grant only the PassRole for the profile's role; the identical refresh starts.
    _put_policy(ctx, iam, caller_role, "pass", [{
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn,
        "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}])
    refresh_id = _retry(lambda: caller.start_instance_refresh(
        AutoScalingGroupName=group, DesiredConfiguration=to_latest), _denied,
        "the caller's refresh after the grant")["InstanceRefreshId"]
    done = _refresh_succeeded(asc, group, refresh_id, budget_s=300.0)
    assert done["DesiredConfiguration"]["LaunchTemplate"]["Version"] == "$Latest", (
        f"the finished refresh records desired configuration {done['DesiredConfiguration']!r}"
    )
    got = [g["LaunchTemplate"] for g in _group(asc, group)]
    assert got == [{"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "$Latest"}], (
        f"after the successful refresh the group describes its template as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
