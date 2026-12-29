"""create-studio-disabled-key-rejected-until-enabled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-disabled-key-rejected-until-enabled"
GROUP = "studio-key-state"
SERVICES = ["emr", "kms"]

_POLICY_NAME = "studio-backup-and-key"
_REQUEST_ID = re.compile(r"Request ID: [^;]*;")
_TAIL = (
    " (Service: AWSEditors; Status Code: 400; Error Code: InvalidRequestException;"
    " Request ID: <id>; Proxy: null)"
)
# EMR's answers while a just-created service role or its policy has not reached it yet.
_ROLE_NOT_READY = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s).",
    "This entity does not have permissions to assume role",
    "The AWS Access Key Id you provided does not exist in our records.",
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _studio_gone(emr, studio_id: str) -> None:
    emr.delete_studio(StudioId=studio_id)
    for _ in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"studio {studio_id!r} is still described after DeleteStudio")


def _bucket_gone(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _role_gone(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _create(ctx, emr, request: dict) -> tuple[str, str]:
    """``("", studio_id)`` when accepted (its delete registered), else ``(code, message)``."""
    try:
        studio_id = emr.create_studio(**request)["StudioId"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
    ctx.on_cleanup(lambda sid=studio_id: _studio_gone(emr, sid))
    return "", studio_id


def _create_retrying(ctx, emr, request: dict, retry_message: str | tuple[str, ...]) -> tuple[str, str]:
    """CreateStudio, re-sent while EMR answers a ``retry_message`` prefix for a change settling."""
    for attempt in range(8):
        code, value = _create(ctx, emr, request)
        if code == "" or not value.startswith(retry_message):
            return code, value
        time.sleep(min(2 ** attempt, 20))
    return code, value


def _studio_listed(emr, name: str) -> bool:
    for page in emr.get_paginator("list_studios").paginate():
        if any(s.get("Name") == name for s in page.get("Studios", [])):
            return True
    return False


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a disabled workspace KMS key, naming the key, and creates no studio;
    after EnableKey the identical request creates a studio that reports that key.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-workspace-storage-encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/enabling-keys.html
    """
    emr = ctx.client("emr")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sim_tag = [{"Key": "sim2real", "Value": CHECK}]

    key_arn = kms.create_key(
        Description="sim2real studio key toggled off and on",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn
    )
    assert key_shape, f"CreateKey Arn {key_arn!r} is not a key ARN of this account and Region"
    partition = key_shape.group(1)
    kms.disable_key(KeyId=key_arn)

    bucket = ctx.unique_name("sim2real-xsvc-studiooff-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _bucket_gone(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-studiooff-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=sim_tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _role_gone(iam, r), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), f"CreateRole Arn {role_arn!r} is not this account's role ARN for {role!r}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": f"arn:{partition}:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:{partition}:s3:::{bucket}/*"},
                {"Effect": "Allow",
                 "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncryptFrom",
                            "kms:ReEncryptTo", "kms:DescribeKey"],
                 "Resource": key_arn},
            ],
        }),
    )

    sg = {}
    for part in ("workspace", "engine"):
        sg[part] = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-studiooff-{part}-"),
            Description=f"sim2real studio {part} traffic",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": sim_tag}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(
            lambda g=sg[part]: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
        ))
    ec2.authorize_security_group_ingress(
        GroupId=sg["engine"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": sg["workspace"]}]}],
    )
    common = {
        "AuthMode": "IAM", "VpcId": net.vpc_id, "SubnetIds": [net.subnet_ids[0]],
        "ServiceRole": role_arn, "WorkspaceSecurityGroupId": sg["workspace"],
        "EngineSecurityGroupId": sg["engine"], "DefaultS3Location": f"s3://{bucket}/backup/",
        "Tags": sim_tag,
    }

    # Positive control with no workspace key: proves the role and its policy are in effect.
    code, value = _create_retrying(
        ctx, emr, {**common, "Name": ctx.unique_name("sim2real-xsvc-studiooff-plain-")},
        _ROLE_NOT_READY,
    )
    assert code == "", f"CreateStudio with no workspace key was refused: {(code, value)!r}"

    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"DescribeKey KeyState after DisableKey {state!r}"

    probe_name = ctx.unique_name("sim2real-xsvc-studiooff-off-")
    probe = {**common, "Name": probe_name, "EncryptionKeyArn": key_arn}
    code, value = _create_retrying(ctx, emr, probe, _ROLE_NOT_READY)
    assert (code, value) == ("InvalidRequestException", f"{key_arn} is disabled." + _TAIL), (
        f"CreateStudio naming a disabled key answered {(code, value)!r}"
    )
    assert not _studio_listed(emr, probe_name), f"refused studio {probe_name!r} is listed"

    kms.enable_key(KeyId=key_arn)
    code, value = _create_retrying(ctx, emr, probe, f"{key_arn} is disabled.")
    assert code == "", f"CreateStudio after EnableKey was refused: {(code, value)!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", value), f"CreateStudio StudioId {value!r}"
    studio = emr.describe_studio(StudioId=value)["Studio"]
    assert (studio.get("Name"), studio.get("EncryptionKeyArn")) == (probe_name, key_arn), (
        f"DescribeStudio Name and EncryptionKeyArn {(studio.get('Name'), studio.get('EncryptionKeyArn'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
