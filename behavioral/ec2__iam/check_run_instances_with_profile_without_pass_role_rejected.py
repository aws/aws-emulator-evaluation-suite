"""run-instances-with-profile-without-pass-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-with-profile-without-pass-role-rejected"
GROUP = "pass-role"
SERVICES = ["ec2", "iam"]

_SIZE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCHER = "launch-only"
_PASS = "pass-instance-role"
_REFUSED = "UnauthorizedOperation"
_SETTLE_S = 240.0


def _undo(fn, *absent: str):
    def _run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _run


def _labels(owner: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": owner}]


def _zone(ec2) -> str:
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    live = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offers)
    assert live, f"no available zone offers {_SIZE}; offerings were {sorted(offers)!r}"
    return live[0]


def _end(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _session(sts, role_arn: str, name: str) -> dict:
    """Temporary credentials for the new launcher role, retried while its trust policy settles."""
    pause = 2.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
            return {"aws_access_key_id": got["AccessKeyId"],
                    "aws_secret_access_key": got["SecretAccessKey"],
                    "aws_session_token": got["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("assume_role retries exhausted")


def _owned_instances(ec2, owner: str) -> list[str]:
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:sim2real", "Values": [owner]},
        {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}])
    return sorted(i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances naming an instance profile is refused UnauthorizedOperation on iam:PassRole for a
    caller allowed ec2:RunInstances alone, launches nothing, and the same request launches once granted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/permission-to-pass-iam-roles.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    owner = ctx.unique_name("sim2real-xsvc-passrole-")
    launcher = f"{owner}-l"
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _labels(owner)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc answered {vpc!r}"
    subnet =ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.73.0.0/27", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(owner)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet answered {subnet!r}"

    instance_trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ec2.amazonaws.com"}}]})
    passed_arn = iam.create_role(RoleName=owner, AssumeRolePolicyDocument=instance_trust,
                                 Tags=[{"Key": "sim2real", "Value": owner}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=owner), "NoSuchEntity"))
    assert passed_arn == f"arn:{partition}:iam::{ctx.account}:role/{owner}", f"role {passed_arn!r}"
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=owner, Tags=[{"Key": "sim2real", "Value": owner}])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=owner), "NoSuchEntity"))
    assert profile_arn == f"arn:{partition}:iam::{ctx.account}:instance-profile/{owner}", (
        f"instance profile ARN {profile_arn!r}")
    iam.add_role_to_instance_profile(InstanceProfileName=owner, RoleName=owner)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=owner, RoleName=owner), "NoSuchEntity"))

    caller_trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    launcher_arn = iam.create_role(RoleName=launcher, AssumeRolePolicyDocument=caller_trust,
                                   Tags=[{"Key": "sim2real", "Value": owner}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=launcher), "NoSuchEntity"))
    iam.put_role_policy(RoleName=launcher, PolicyName=_LAUNCHER, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags",
                                           "ec2:DescribeAvailabilityZones"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:GetInstanceProfile", "Resource": profile_arn},
        ],
    }))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=launcher, PolicyName=_LAUNCHER),
                         "NoSuchEntity"))
    scoped = ctx.client("ec2", creds=_session(sts, launcher_arn, "launcher"))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{launcher}/launcher"

    # The launcher's own grant is in force before the PassRole refusal is graded.
    end = time.monotonic() + _SETTLE_S
    while True:
        try:
            zones = scoped.describe_availability_zones()["AvailabilityZones"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED or time.monotonic() > end:
                raise
        time.sleep(2.0)
    assert zones and {z["RegionName"] for z in zones} == {ctx.region}, f"zones read {zones!r}"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} holds {image!r}, not an image id"
    request = {
        "ImageId": image, "InstanceType": _SIZE, "MinCount": 1, "MaxCount": 1, "SubnetId": subnet,
        "IamInstanceProfile": {"Arn": profile_arn},
        "TagSpecifications": [{"ResourceType": "instance", "Tags": _labels(owner)},
                              {"ResourceType": "volume", "Tags": _labels(owner)}],
    }

    try:
        wrongly = scoped.run_instances(**request)["Instances"][0]["InstanceId"]
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(_undo(lambda: _end(ec2, wrongly), "InvalidInstanceID.NotFound"))
        raise AssertionError(f"RunInstances without iam:PassRole launched {wrongly!r}")
    assert code == _REFUSED, f"RunInstances without iam:PassRole answered {code!r}"
    blob = message.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[A-Za-z0-9_-]{64,}", blob), f"no encoded failure message ends {message!r}"
    assert message == (
        f"You are not authorized to perform this operation. User: {session_arn} is not authorized "
        f"to perform: iam:PassRole on resource: {passed_arn} because no identity-based policy "
        f"allows the iam:PassRole action. Encoded authorization failure message: {blob}"
    ), f"the PassRole refusal read {message!r}"
    assert _owned_instances(ec2, owner) == [], "the refused RunInstances left an instance behind"

    iam.put_role_policy(RoleName=launcher, PolicyName=_PASS, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": passed_arn,
                       "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}],
    }))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=launcher, PolicyName=_PASS),
                         "NoSuchEntity"))
    end = time.monotonic() + _SETTLE_S
    while True:
        try:
            iid = scoped.run_instances(**request)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED or time.monotonic() > end:
                raise
        time.sleep(2.0)
    ctx.on_cleanup(_undo(lambda: _end(ec2, iid), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances answered id {iid!r}"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    held = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    assert held.get("IamInstanceProfile", {}).get("Arn") == profile_arn, (
        f"the launched instance carries profile {held.get('IamInstanceProfile')!r}")
    links = ec2.describe_iam_instance_profile_associations(
        Filters=[{"Name": "instance-id", "Values": [iid]}])["IamInstanceProfileAssociations"]
    assert [(a["IamInstanceProfile"]["Arn"], a["State"]) for a in links] == [(profile_arn, "associated")], (
        f"the instance's profile associations read {links!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
