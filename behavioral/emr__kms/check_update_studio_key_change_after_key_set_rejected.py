"""update-studio-key-change-after-key-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-studio-key-change-after-key-set-rejected"
GROUP = "studio-key-update"
SERVICES = ["emr", "kms"]

_ACCESS = "studio-rekey-access"
_REQUEST_ID = re.compile(r"Request ID: [^;]*;")
# EMR's refusal while a just-created service role or its policy is not yet in effect.
_ROLE_PENDING = (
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


def _drop_studio(emr, studio_id: str) -> None:
    emr.delete_studio(StudioId=studio_id)
    for _ in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"DescribeStudio keeps answering for {studio_id!r} after its delete")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_ACCESS)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _update(emr, studio_id: str, key_arn: str) -> tuple[str, str]:
    """UpdateStudio setting ``key_arn``: ``("", "")`` when accepted, else (code, message); re-sent
    only while EMR still answers that the new service role is not in effect."""
    for attempt in range(8):
        try:
            emr.update_studio(StudioId=studio_id, EncryptionKeyArn=key_arn)
            return "", ""
        except ClientError as exc:
            err = exc.response["Error"]
            code = err.get("Code", "")
            message = _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
        if not message.startswith(_ROLE_PENDING):
            return code, message
        time.sleep(min(2 ** attempt, 20))
    return code, message


def _studio_key(emr, studio_id: str) -> str | None:
    return emr.describe_studio(StudioId=studio_id)["Studio"].get("EncryptionKeyArn")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateStudio sets a workspace key on a studio created without one, and once a key is set
    refuses to change it as immutable; DescribeStudio keeps reporting the first key.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-workspace-storage-encryption.html
    """
    emr = ctx.client("emr")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    keys = []
    for purpose in ("first", "second"):
        arn = kms.create_key(
            Description=f"sim2real studio {purpose} workspace key",
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )["KeyMetadata"]["Arn"]
        ctx.on_cleanup(_teardown(
            lambda k=arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        ))
        keys.append(arn)
    first_key, second_key = keys
    key_shape = rf"arn:(aws[a-z-]*):kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    shapes = [re.fullmatch(key_shape, arn) for arn in keys]
    assert all(shapes), f"CreateKey Arns {keys!r} are not key ARNs of this account and Region"
    assert first_key != second_key, f"two CreateKey calls returned one Arn {first_key!r}"
    partition = shapes[0].group(1)

    bucket = ctx.unique_name("sim2real-xsvc-studiorekey-").lower()[:63]
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-studiorekey-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=marker,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), f"CreateRole Arn {role_arn!r} is not this account's role ARN for {role!r}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_ACCESS,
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
                 "Resource": [first_key, second_key]},
            ],
        }),
    )

    ws_group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-studiorekey-ws-"),
        Description="sim2real studio workspaces",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda g=ws_group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
    ))
    engine_group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-studiorekey-eng-"),
        Description="sim2real studio cluster engine",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda g=engine_group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
    ))
    ec2.authorize_security_group_ingress(
        GroupId=engine_group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": ws_group}]}],
    )

    studio_id = None
    last = None
    for attempt in range(8):
        try:
            studio_id = emr.create_studio(
                Name=ctx.unique_name("sim2real-xsvc-studiorekey-"), AuthMode="IAM",
                VpcId=net.vpc_id, SubnetIds=[net.subnet_ids[0]], ServiceRole=role_arn,
                WorkspaceSecurityGroupId=ws_group, EngineSecurityGroupId=engine_group,
                DefaultS3Location=f"s3://{bucket}/files/", Tags=marker,
            )["StudioId"]
            ctx.on_cleanup(lambda sid=studio_id: _drop_studio(emr, sid))
            break
        except ClientError as exc:
            last = exc.response["Error"]
            if not last.get("Message", "").startswith(_ROLE_PENDING):
                raise
        time.sleep(min(2 ** attempt, 20))
    assert studio_id is not None, f"CreateStudio kept refusing the new service role: {last!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", studio_id), f"CreateStudio StudioId {studio_id!r}"
    created_key = _studio_key(emr, studio_id)
    assert created_key is None, f"a studio created without a key reports key {created_key!r}"

    # Legal neighbour: the first key set on a keyless studio is accepted.
    got = _update(emr, studio_id, first_key)
    assert got == ("", ""), f"UpdateStudio setting the first key was refused: {got!r}"
    shown = None
    for _ in range(15):
        shown = _studio_key(emr, studio_id)
        if shown == first_key:
            break
        time.sleep(2)
    assert shown == first_key, f"after setting the first key DescribeStudio reports {shown!r}"

    got = _update(emr, studio_id, second_key)
    assert got == (
        "InvalidRequestException",
        "'EncryptionKeyArn' is an immutable property. (Service: AWSEditors; Status Code: 400; "
        "Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)",
    ), f"UpdateStudio replacing a set key answered {got!r}"
    kept = _studio_key(emr, studio_id)
    assert kept == first_key, f"after the refused change DescribeStudio reports key {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
