"""asg-version-specified-condition-denies-latest-alias-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asg-version-specified-condition-denies-latest-alias-rejected"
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


def _network(ctx, ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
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
    """A deny on autoscaling:LaunchTemplateVersionSpecified false refuses a group on $Latest and
    admits the same template by its version number; removing the deny admits $Latest.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    asc = ctx.client("autoscaling")
    sts = ctx.client("sts")

    subnet = _network(ctx, ec2)
    lt_name = ctx.unique_name("sim2real-xsvc-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))

    caller_role = ctx.unique_name("sim2real-xsvc-caller-")
    caller_arn = _role(ctx, iam, caller_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _put_policy(ctx, iam, caller_role, "launch", [{"Effect": "Allow", "Resource": "*", "Action": [
        "autoscaling:CreateAutoScalingGroup", "autoscaling:CreateOrUpdateTags",
        "ec2:RunInstances", "ec2:CreateTags", "ec2:Describe*", "ssm:GetParameters"]}])
    _put_policy(ctx, iam, caller_role, "pinned", [{
        "Effect": "Deny", "Action": "autoscaling:CreateAutoScalingGroup", "Resource": "*",
        "Condition": {"Bool": {"autoscaling:LaunchTemplateVersionSpecified": "false"}}}])
    assumed = _retry(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName="asg-caller"),
                     _denied, "assuming the caller role")
    creds = assumed["Credentials"]
    caller = ctx.client("autoscaling", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    common = {"MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
              "Tags": [dict(_TAG[0], PropagateAtLaunch=False)]}

    # Positive control: the legal neighbour names the version by its number.
    numbered = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, numbered))
    _retry(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=numbered, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        **common), _denied, "the caller's numbered-version group")
    got = [g["LaunchTemplate"] for g in _group(asc, numbered)]
    assert got == [{"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "1"}], (
        f"the numbered-version group describes its template as {got!r}"
    )

    aliased = ctx.unique_name("sim2real-xsvc-asg-")
    ctx.on_cleanup(lambda: _delete_group(asc, aliased))
    code, message = _refusal(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=aliased, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        **common))
    resource = (f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:autoScalingGroup:*:"
                f"autoScalingGroupName/{aliased}")
    expected = ("AccessDenied",
                f"User: {assumed['AssumedRoleUser']['Arn']} is not authorized to perform: "
                f"autoscaling:CreateAutoScalingGroup on resource: {resource} "
                f"with an explicit deny in an identity-based policy")
    assert (code, message) == expected, (
        f"$Latest under the version-pinning deny answered {(code, message)!r}, expected {expected!r}"
    )
    assert _group(asc, aliased) == [], f"the refused create left group {aliased!r} behind"

    # Restore: drop only the deny; the identical $Latest call is admitted.
    iam.delete_role_policy(RoleName=caller_role, PolicyName="pinned")
    _retry(lambda: caller.create_auto_scaling_group(
        AutoScalingGroupName=aliased, LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        **common), _denied, "the caller's $Latest group once the deny is gone")
    got = [g["LaunchTemplate"] for g in _group(asc, aliased)]
    assert got == [{"LaunchTemplateId": lt_id, "LaunchTemplateName": lt_name, "Version": "$Latest"}], (
        f"without the deny the $Latest group describes its template as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
