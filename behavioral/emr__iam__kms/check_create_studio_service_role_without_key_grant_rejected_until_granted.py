"""create-studio-service-role-without-key-grant-rejected-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-service-role-without-key-grant-rejected-until-granted"
GROUP = "studio-key-access"
SERVICES = ["emr", "iam", "kms"]

_STORAGE_POLICY = "studio-storage"
_KEY_POLICY = "studio-key-use"
_REQUEST_ID = re.compile(r"Request ID: [^;]*;")
_NO_ACCESS = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s)."
    " Review the policies for the service role and the resource policies for the S3 location and"
    " KMS key(s) to ensure that permission is granted."
)
# EMR's answers while a just-created role or its sessions have not reached it yet.
_TRUST_PENDING = (
    "This entity does not have permissions to assume role",
    "The AWS Access Key Id you provided does not exist in our records.",
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SUFFIX = (
    " (Service: AWSEditors; Status Code: 400; Error Code: InvalidRequestException;"
    " Request ID: <id>; Proxy: null)"
)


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


def _remove_studio(emr, studio_id: str) -> None:
    """DeleteStudio, then read until DescribeStudio no longer finds it."""
    emr.delete_studio(StudioId=studio_id)
    for _ in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"studio {studio_id!r} still described after DeleteStudio")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _attempt(ctx, emr, request: dict) -> tuple[str, str]:
    """``("", studio_id)`` when CreateStudio accepts (its delete registered), else (code, message)."""
    try:
        studio_id = emr.create_studio(**request)["StudioId"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
    ctx.on_cleanup(lambda sid=studio_id: _remove_studio(emr, sid))
    return "", studio_id


def _accepted_after_propagation(ctx, emr, request: dict, grant_settles: bool = True) -> tuple[str, str]:
    """CreateStudio, re-sent while the new role is not in effect or, with ``grant_settles``, while
    EMR answers the role refusal of a policy change still settling."""
    for attempt in range(8):
        code, value = _attempt(ctx, emr, request)
        settling = value.startswith(_TRUST_PENDING) or (
            grant_settles and value == _NO_ACCESS + _SUFFIX
        )
        if code == "" or not settling:
            return code, value
        time.sleep(min(2 ** attempt, 20))
    return code, value


def _studio_names(emr) -> set[str]:
    names: set[str] = set()
    for page in emr.get_paginator("list_studios").paginate():
        names.update(s.get("Name", "") for s in page.get("Studios", []))
    return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a workspace key the service role holds no KMS permission on and creates
    nothing; once the role's policy grants that key, the same request creates a studio using it.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-workspace-storage-encryption.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    key_arn = kms.create_key(
        Description="sim2real studio workspace key",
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

    bucket = ctx.unique_name("sim2real-xsvc-studiokey-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-xsvc-studiokey-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=tagged,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), f"CreateRole Arn {role_arn!r} is not this account's role ARN for {role!r}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_STORAGE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": f"arn:{partition}:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            ],
        }),
    )

    groups = {}
    for side in ("workspace", "engine"):
        group_id = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-studiokey-{side}-"),
            Description=f"sim2real studio {side}",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tagged}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(
            lambda g=group_id: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
        ))
        groups[side] = group_id
    ec2.authorize_security_group_ingress(
        GroupId=groups["engine"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": groups["workspace"]}]}],
    )

    def request(name: str, **extra) -> dict:
        return {
            "Name": name, "AuthMode": "IAM", "VpcId": net.vpc_id,
            "SubnetIds": [net.subnet_ids[0]], "ServiceRole": role_arn,
            "WorkspaceSecurityGroupId": groups["workspace"],
            "EngineSecurityGroupId": groups["engine"],
            "DefaultS3Location": f"s3://{bucket}/workspaces/", "Tags": tagged, **extra,
        }

    # Positive control: with no workspace key the role's storage grant is enough.
    code, value = _accepted_after_propagation(
        ctx, emr, request(ctx.unique_name("sim2real-xsvc-studiokey-plain-"))
    )
    assert code == "", f"CreateStudio with no workspace key was refused: {(code, value)!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", value), f"keyless CreateStudio StudioId {value!r}"

    keyed_name = ctx.unique_name("sim2real-xsvc-studiokey-keyed-")
    keyed = request(keyed_name, EncryptionKeyArn=key_arn)
    code, value = _accepted_after_propagation(ctx, emr, keyed, grant_settles=False)
    assert (code, value) == ("InvalidRequestException", _NO_ACCESS + _SUFFIX), (
        f"CreateStudio naming a key the role may not use answered {(code, value)!r}"
    )
    names = _studio_names(emr)
    assert keyed_name not in names, f"the refused CreateStudio left studio {keyed_name!r} listed"

    iam.put_role_policy(
        RoleName=role,
        PolicyName=_KEY_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:ReEncryptFrom",
                                      "kms:ReEncryptTo", "kms:DescribeKey"],
                           "Resource": key_arn}],
        }),
    )
    code, value = _accepted_after_propagation(ctx, emr, keyed)
    assert code == "", f"CreateStudio after granting the key was refused: {(code, value)!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", value), f"CreateStudio StudioId {value!r}"
    studio = emr.describe_studio(StudioId=value)["Studio"]
    assert (studio.get("Name"), studio.get("EncryptionKeyArn")) == (keyed_name, key_arn), (
        f"DescribeStudio Name and EncryptionKeyArn {(studio.get('Name'), studio.get('EncryptionKeyArn'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
