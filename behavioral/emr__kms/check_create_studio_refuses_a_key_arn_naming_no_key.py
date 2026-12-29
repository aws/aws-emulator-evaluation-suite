"""create-studio-refuses-a-key-arn-naming-no-key."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-refuses-a-key-arn-naming-no-key"
GROUP = "studio-encryption"
SERVICES = ["emr", "kms"]

_ROLE_POLICY = "workspace-backup-access"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]+;")
# Refusals EMR answers while a just-created role or its inline policy is still propagating.
_NOT_YET_PROPAGATED = (
    "This entity does not have permissions to assume role",
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s).",
)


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


def _outcome(call) -> tuple[str, str, dict | None]:
    """``(code, message, None)`` for a refused call, ``("", "", response)`` for an accepted one."""
    try:
        return "", "", call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", ""), None


def _create_once_role_propagated(emr, request: dict) -> tuple[str, str, dict | None]:
    """CreateStudio, re-sent while the just-created service role or its policy propagates."""
    for attempt in range(8):
        code, message, accepted = _outcome(lambda: emr.create_studio(**request))
        if accepted is not None or not message.startswith(_NOT_YET_PROPAGATED):
            return code, message, accepted
        time.sleep(min(2 ** attempt, 20))
    return code, message, accepted


def _schedule_key_deletion(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _drop_studio(emr, studio_id: str) -> None:
    """DeleteStudio, then read until DescribeStudio stops finding the studio."""
    emr.delete_studio(StudioId=studio_id)
    for attempt in range(30):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"DescribeStudio still finds studio {studio_id!r} after DeleteStudio")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _listed_studio_names(emr) -> set[str]:
    seen: set[str] = set()
    for page in emr.get_paginator("list_studios").paginate():
        seen.update(entry.get("Name", "") for entry in page.get("Studios", []))
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses an EncryptionKeyArn naming a KMS key the account does not hold and
    leaves no studio, while the same request naming a key the service role may use creates a
    studio whose DescribeStudio reports that key.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-workspace-storage.html
    """
    emr = ctx.client("emr")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    net = ctx.network()
    label = [{"Key": "sim2real", "Value": CHECK}]

    key = kms.create_key(
        Description="sim2real key for studio workspace backups",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k), "NotFoundException"))
    key_arn = key["Arn"]
    assert re.match(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$", key_arn), (
        f"CreateKey Arn {key_arn!r}"
    )
    partition = key_arn.split(":")[1]
    # A well-formed key ARN in this account and Region whose key id was never minted.
    phantom_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"

    bucket = ctx.unique_name("sim2real-studio-key-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})

    role = ctx.unique_name("sim2real-studio-key-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=label,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_ROLE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": f"arn:{partition}:s3:::{bucket}"},
                {"Effect": "Allow",
                 "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:{partition}:s3:::{bucket}/*"},
                {"Effect": "Allow",
                 "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
                 "Resource": key_arn},
            ],
        }),
    )

    group_ids = {}
    for part in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-studio-key-{part}-"),
            Description=f"sim2real studio {part} group",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
        )["GroupId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
        )
        group_ids[part] = gid
    ec2.authorize_security_group_ingress(
        GroupId=group_ids["engine"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": group_ids["workspace"]}]}],
    )

    studio_name = ctx.unique_name("sim2real-studio-key-")
    request = {
        "Name": studio_name,
        "AuthMode": "IAM",
        "VpcId": net.vpc_id,
        "SubnetIds": [net.subnet_ids[0]],
        "ServiceRole": role_arn,
        "WorkspaceSecurityGroupId": group_ids["workspace"],
        "EngineSecurityGroupId": group_ids["engine"],
        "DefaultS3Location": f"s3://{bucket}/workspaces/",
        "Tags": label,
    }

    code, message, accepted = _create_once_role_propagated(
        emr, {**request, "EncryptionKeyArn": phantom_arn}
    )
    if accepted is not None:
        ctx.on_cleanup(lambda sid=accepted["StudioId"]: _drop_studio(emr, sid))
    assert accepted is None, f"CreateStudio accepted a key ARN naming no key: {accepted!r}"
    expected = (
        f"Key '{phantom_arn}' does not exist (Service: AWSEditors; Status Code: 400; "
        "Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)"
    )
    assert (code, _REQUEST_ID.sub("Request ID: <id>;", message)) == (
        "InvalidRequestException", expected
    ), f"CreateStudio naming a key that does not exist was refused with {(code, message)!r}"
    assert studio_name not in _listed_studio_names(emr), (
        f"the refused CreateStudio still left studio {studio_name!r} in ListStudios"
    )

    # Legal neighbour: the identical request naming the check's own key is accepted.
    code, message, accepted = _create_once_role_propagated(
        emr, {**request, "EncryptionKeyArn": key_arn}
    )
    assert accepted is not None, (
        f"CreateStudio naming the check's own key was refused with {(code, message)!r}"
    )
    studio_id = accepted["StudioId"]
    ctx.on_cleanup(lambda sid=studio_id: _drop_studio(emr, sid))
    assert re.match(r"^es-[A-Z0-9]+$", studio_id), f"CreateStudio StudioId {studio_id!r}"

    studio = emr.describe_studio(StudioId=studio_id)["Studio"]
    assert studio.get("EncryptionKeyArn") == key_arn, (
        f"DescribeStudio EncryptionKeyArn {studio.get('EncryptionKeyArn')!r}, expected the key created"
    )
    assert (studio.get("Name"), studio.get("ServiceRole")) == (studio_name, role_arn), (
        f"DescribeStudio Name and ServiceRole {(studio.get('Name'), studio.get('ServiceRole'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
