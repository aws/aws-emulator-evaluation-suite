"""terminate-instances-scoped-by-resource-tag-and-requested-region."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-instances-scoped-by-resource-tag-and-requested-region"
GROUP = "resource-level-permissions"
SERVICES = ["ec2", "iam"]

_SIZE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_STAGE_KEY = "sim2real-stage"
_GRANTED = "retire"
_WITHHELD = "hold"
_POLICY = "terminate-by-stage"
_REFUSED = "UnauthorizedOperation"
_SETTLE_S = 240.0


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; returning normally is a failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _undo(fn, *absent: str):
    def _run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _run


def _labels(owner: str, stage: str | None = None) -> list[dict]:
    out = [{"Key": "sim2real", "Value": owner}]
    if stage is not None:
        out.append({"Key": _STAGE_KEY, "Value": stage})
    return out


def _grant(partition: str, account: str, region: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:DescribeAvailabilityZones", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": "ec2:TerminateInstances",
                "Resource": f"arn:{partition}:ec2:*:{account}:instance/*",
                "Condition": {"StringEquals": {
                    f"ec2:ResourceTag/{_STAGE_KEY}": _GRANTED,
                    "aws:RequestedRegion": region,
                }},
            },
        ],
    })


def _session(sts, role_arn: str, name: str, policy: str | None = None) -> dict:
    """Temporary credentials for the new role, retried while its trust policy settles."""
    extra = {} if policy is None else {"Policy": policy}
    pause = 2.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=name, **extra)["Credentials"]
            return {"aws_access_key_id": got["AccessKeyId"],
                    "aws_secret_access_key": got["SecretAccessKey"],
                    "aws_session_token": got["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("assume_role retries exhausted")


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


def _state(ec2, iid: str) -> str:
    rows = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    return rows[0]["Instances"][0]["State"]["Name"]


def _denial_parts(message: str) -> tuple[str, str, str]:
    """(details URL, authorization id, encoded failure message): the per-request part of a denial."""
    found = re.search(
        r"Go to (https://\S+) for complete details, or call the GetRequestAuthorizationDetails API "
        r"with the following authorization id: ([a-z0-9]{8,64})\. Encoded authorization failure "
        r"message: ([A-Za-z0-9_-]{64,})$", message)
    assert found, f"no per-request authorization details end {message!r}"
    url, auth_id, blob = found.groups()
    assert url.endswith(f"/authorization-details/{auth_id}"), f"details URL {url!r} for {auth_id!r}"
    return url, auth_id, blob


def _denial(caller: str, resource: str, policy_kind: str, message: str) -> str:
    url, auth_id, blob = _denial_parts(message)
    return (f"You are not authorized to perform this operation. User: {caller} is not authorized to "
            f"perform: ec2:TerminateInstances on resource: {resource} because no {policy_kind} "
            f"allows the ec2:TerminateInstances action. Go to {url} for complete details, or call "
            f"the GetRequestAuthorizationDetails API with the following authorization id: "
            f"{auth_id}. Encoded authorization failure message: {blob}")


def _until_in_force(client) -> list[dict]:
    """Zones the role's unconditioned statement returns, polled until its inline policy applies."""
    end = time.monotonic() + _SETTLE_S
    while True:
        try:
            return client.describe_availability_zones()["AvailabilityZones"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED or time.monotonic() > end:
                raise
        time.sleep(2.0)


def _until_terminated(ec2, iid: str) -> str:
    end = time.monotonic() + _SETTLE_S
    while True:
        seen = _state(ec2, iid)
        if seen == "terminated" or time.monotonic() > end:
            return seen
        time.sleep(2.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy granting TerminateInstances only on instances tagged stage=retire in this Region refuses
    an instance tagged otherwise, and an identity or session policy pinned to another Region refuses
    the tagged one, which the in-Region grant then terminates.

    Reference: https://aws.amazon.com/blogs/security/demystifying-ec2-resource-level-permissions/
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-requestedregion
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    owner = ctx.unique_name("sim2real-xsvc-termscope-")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _labels(owner)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"CreateVpc answered {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.71.0.0/27", AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(owner)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"CreateSubnet answered {subnet!r}"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} holds {image!r}, not an image id"

    def launch(stage: str) -> str:
        iid = ec2.run_instances(
            ImageId=image, InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet,
            TagSpecifications=[{"ResourceType": "instance", "Tags": _labels(owner, stage)},
                               {"ResourceType": "volume", "Tags": _labels(owner)}],
        )["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_undo(lambda i=iid: _end(ec2, i), "InvalidInstanceID.NotFound"))
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances answered id {iid!r}"
        return iid

    tagged = launch(_GRANTED)
    other = launch(_WITHHELD)
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[tagged, other], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=owner, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": owner}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=owner), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{owner}", f"role ARN {role_arn!r}"
    policy = _grant(partition, ctx.account, ctx.region)
    iam.put_role_policy(RoleName=owner, PolicyName=_POLICY, PolicyDocument=policy)
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=owner, PolicyName=_POLICY),
                         "NoSuchEntity"))

    elsewhere = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"]
                       if r["RegionName"] != ctx.region)[0]
    pinned_away = _grant(partition, ctx.account, elsewhere)

    roamer = f"{owner}-r"
    roamer_arn = iam.create_role(RoleName=roamer, AssumeRolePolicyDocument=trust,
                                 Tags=[{"Key": "sim2real", "Value": owner}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=roamer), "NoSuchEntity"))
    assert roamer_arn == f"arn:{partition}:iam::{ctx.account}:role/{roamer}", (
        f"role ARN {roamer_arn!r}")
    iam.put_role_policy(RoleName=roamer, PolicyName=_POLICY, PolicyDocument=pinned_away)
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=roamer, PolicyName=_POLICY),
                         "NoSuchEntity"))

    full = ctx.client("ec2", creds=_session(sts, role_arn, "stage-full"))
    away = ctx.client("ec2", creds=_session(sts, role_arn, "stage-away", pinned_away))
    full_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{owner}/stage-full"
    away_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{owner}/stage-away"
    roaming = ctx.client("ec2", creds=_session(sts, roamer_arn, "stage-roam"))
    roaming_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{roamer}/stage-roam"

    # The unconditioned statement proves each inline policy is in force before any refusal is graded.
    for label, client in (("in-Region", full), ("Region-pinned", roaming)):
        zones = _until_in_force(client)
        assert zones and {z["RegionName"] for z in zones} == {ctx.region}, (
            f"the {label} role's DescribeAvailabilityZones answered {zones!r}")

    def arn_of(iid: str) -> str:
        return f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/{iid}"

    code, message = _refusal(lambda: full.terminate_instances(InstanceIds=[other]))
    assert code == _REFUSED, f"terminating the {_WITHHELD!r}-tagged instance answered {code!r}"
    assert message == _denial(full_arn, arn_of(other), "identity-based policy", message), (
        f"the tag-mismatch refusal read {message!r}")

    code, message = _refusal(lambda: away.terminate_instances(InstanceIds=[tagged]))
    assert code == _REFUSED, f"a session pinned to {elsewhere!r} answered {code!r}"
    assert message == _denial(away_arn, arn_of(tagged), "session policy", message), (
        f"the Region-mismatch refusal read {message!r}")

    code, message = _refusal(lambda: roaming.terminate_instances(InstanceIds=[tagged]))
    assert code == _REFUSED, f"an identity policy pinned to {elsewhere!r} answered {code!r}"
    assert message == _denial(roaming_arn, arn_of(tagged), "identity-based policy", message), (
        f"the identity-policy Region refusal read {message!r}")

    states = {iid: _state(ec2, iid) for iid in (tagged, other)}
    assert states == {tagged: "running", other: "running"}, (
        f"after three refused terminations the instances read {states!r}, expected both running")

    changes = full.terminate_instances(InstanceIds=[tagged])["TerminatingInstances"]
    assert [c["InstanceId"] for c in changes] == [tagged], f"TerminateInstances answered {changes!r}"
    assert changes[0]["PreviousState"]["Name"] == "running", f"previous state {changes!r}"
    final = _until_terminated(ec2, tagged)
    assert final == "terminated", f"the granted instance settled at {final!r}, not terminated"
    assert _state(ec2, other) == "running", "the refused instance left the running state"

    # Retagging the withheld instance is the one change that brings it under the grant.
    ec2.create_tags(Resources=[other], Tags=[{"Key": _STAGE_KEY, "Value": _GRANTED}])
    end = time.monotonic() + _SETTLE_S
    while True:
        try:
            changes = full.terminate_instances(InstanceIds=[other])["TerminatingInstances"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _REFUSED or time.monotonic() > end:
                raise
        time.sleep(2.0)
    assert [c["InstanceId"] for c in changes] == [other], f"TerminateInstances answered {changes!r}"
    final = _until_terminated(ec2, other)
    assert final == "terminated", f"the retagged instance settled at {final!r}, not terminated"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
