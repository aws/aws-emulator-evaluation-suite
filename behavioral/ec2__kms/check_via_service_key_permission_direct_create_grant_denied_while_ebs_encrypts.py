"""via-service-key-permission-direct-create-grant-denied-while-ebs-encrypts."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "via-service-key-permission-direct-create-grant-denied-while-ebs-encrypts"
GROUP = "cross-service"
SERVICES = ["ec2", "kms"]

_KEY_ACTIONS = [
    "kms:CreateGrant",
    "kms:Decrypt",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:ReEncryptFrom",
    "kms:ReEncryptTo",
]
_SESSION = "ebs-key-user"
_VOLUME_ACTIONS = ["ec2:CreateVolume", "ec2:CreateTags", "ec2:DescribeVolumes"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {result!r}")


def _retry_denied(fn, codes, attempts=8):
    """``fn()`` once a new policy is effective: retries only the denial codes, a bounded number of times."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _schedule_key_deletion(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_volume(ec2, volume_id):
    ec2.delete_volume(VolumeId=volume_id)
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _grants(kms, key_id):
    pages = kms.get_paginator("list_grants").paginate(KeyId=key_id)
    return [g for page in pages for g in page["Grants"]]


def _until(fn, done, timeout_s=120.0):
    deadline = time.monotonic() + timeout_s
    while True:
        value = fn()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {value!r}")
        time.sleep(2)


def _zone(ec2):
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    names = sorted(z["ZoneName"] for z in zones)
    assert names, f"no available availability zone in {ec2.meta.region_name!r}"
    return names[0]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key permission scoped by kms:ViaService to EC2 lets EBS encrypt the caller's volume,
    yet the same caller's direct CreateGrant is AccessDeniedException and creates no grant.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-viasvc-")
    tag = [{"Key": "sim2real", "Value": name}]

    key = kms.create_key(Description=name, Tags=[{"TagKey": "sim2real", "TagValue": name}])
    key_arn = key["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    key_shape = rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    assert re.fullmatch(key_shape, key_arn), f"CreateKey returned an ARN of shape {key_arn!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scoped = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _VOLUME_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": "kms:DescribeKey", "Resource": key_arn},
        {"Effect": "Allow", "Action": _KEY_ACTIONS, "Resource": key_arn,
         "Condition": {"StringEquals": {"kms:ViaService": f"ec2.{ctx.region}.amazonaws.com"}}},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="via-ec2", PolicyDocument=json.dumps(scoped))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="via-ec2"), "NoSuchEntity"))

    role_arn = f"arn:aws:iam::{ctx.account}:role/{name}"
    creds = _retry_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        ("AccessDenied",))
    as_role = {"aws_access_key_id": creds["AccessKeyId"],
               "aws_secret_access_key": creds["SecretAccessKey"],
               "aws_session_token": creds["SessionToken"]}
    role_kms = ctx.client("kms", creds=as_role)
    role_ec2 = ctx.client("ec2", creds=as_role)
    # The unconditioned DescribeKey answering shows the role's policy is in effect at KMS.
    _retry_denied(lambda: role_kms.describe_key(KeyId=key_arn), ("AccessDeniedException",))
    _retry_denied(lambda: role_ec2.describe_volumes(MaxResults=5), ("UnauthorizedOperation",))

    zone = _zone(ec2)
    volume_id = role_ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_arn,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )["VolumeId"]
    ctx.on_cleanup(_teardown(lambda v=volume_id: _delete_volume(ec2, v), "InvalidVolume.NotFound"))
    assert volume_id.startswith("vol-"), f"CreateVolume returned an id of shape {volume_id!r}"
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    volume = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    seen = (volume["State"], volume["Encrypted"], volume.get("KmsKeyId"))
    assert seen == ("available", True, key_arn), (
        f"the volume EBS encrypted through EC2 reads (state, encrypted, key) {seen!r}"
    )

    # The one break: the role calls KMS itself rather than through EC2.
    grant_name = ctx.unique_name("sim2real-xsvc-grant-")
    def direct_grant():
        return role_kms.create_grant(
            KeyId=key_arn, GranteePrincipal=role_arn, Operations=["Decrypt"], Name=grant_name)

    got = _refusal(direct_grant)
    expected = ("AccessDeniedException",
                f"User: arn:aws:sts::{ctx.account}:assumed-role/{name}/{_SESSION} is not "
                f"authorized to perform: kms:CreateGrant on resource: {key_arn} because no "
                "identity-based policy allows the kms:CreateGrant action")
    assert got == expected, f"a direct CreateGrant answered {got!r}, expected {expected!r}"
    named = [g["GrantId"] for g in _grants(kms, key_arn) if g.get("Name") == grant_name]
    assert named == [], f"the refused CreateGrant left {len(named)} grant(s) on the key"

    # Restored: the same permission without the ViaService condition lets the identical call in.
    direct = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "kms:CreateGrant", "Resource": key_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="direct-grant", PolicyDocument=json.dumps(direct))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="direct-grant"), "NoSuchEntity"))
    grant_id = _retry_denied(direct_grant, ("AccessDeniedException",))["GrantId"]
    ctx.on_cleanup(_teardown(
        lambda g=grant_id: kms.revoke_grant(KeyId=key_arn, GrantId=g), "NotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{64}", grant_id), f"CreateGrant returned a grant id of shape {grant_id!r}"
    listed = _until(
        lambda: [(g["GrantId"], g["GranteePrincipal"], g["Operations"])
                 for g in _grants(kms, key_arn) if g.get("Name") == grant_name],
        bool)
    assert listed == [(grant_id, role_arn, ["Decrypt"])], (
        f"the key lists {listed!r} for the grant the restored call created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
