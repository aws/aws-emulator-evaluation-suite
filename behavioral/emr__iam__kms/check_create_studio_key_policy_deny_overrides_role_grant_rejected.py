"""create-studio-key-policy-deny-overrides-role-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-key-policy-deny-overrides-role-grant-rejected"
GROUP = "studio-key-access"
SERVICES = ["emr", "iam", "kms"]

_ROLE_POLICY = "studio-storage-and-key"
_REQUEST_ID = re.compile(r"Request ID: [^;]*;")
_ROLE_REFUSED = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s)."
    " Review the policies for the service role and the resource policies for the S3 location and"
    " KMS key(s) to ensure that permission is granted. (Service: AWSEditors; Status Code: 400;"
    " Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)"
)

# EMR's answers while a just-created role or its sessions have not reached it yet.
_TRUST_PENDING = (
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


def _delete_studio_and_wait(emr, studio_id: str) -> None:
    emr.delete_studio(StudioId=studio_id)
    for _ in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"DescribeStudio still finds {studio_id!r} after its delete")


def _delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _key_policy(admin_arn: str, denied_role_arn: str | None) -> str:
    """A key policy delegating to the account's IAM policies, optionally denying one role."""
    statements = [{"Sid": "AccountAdministers", "Effect": "Allow",
                   "Principal": {"AWS": admin_arn}, "Action": "kms:*", "Resource": "*"}]
    if denied_role_arn:
        statements.append({"Sid": "StudioRoleDenied", "Effect": "Deny",
                           "Principal": {"AWS": denied_role_arn},
                           "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _create_denying_key(kms, policy: str) -> str:
    """CreateKey, re-sent while KMS does not yet recognise the just-created role as a principal."""
    for attempt in range(8):
        try:
            return kms.create_key(
                Description="sim2real studio key denying its service role",
                Policy=policy,
                Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
            )["KeyMetadata"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocumentException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _studio_call(ctx, emr, request: dict) -> tuple[str, str]:
    """``("", studio_id)`` for an accepted CreateStudio (delete registered), else (code, message)."""
    try:
        studio_id = emr.create_studio(**request)["StudioId"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
    ctx.on_cleanup(lambda sid=studio_id: _delete_studio_and_wait(emr, sid))
    return "", studio_id


def _studio_call_settled(ctx, emr, request: dict, refusal_settles: bool = True) -> tuple[str, str]:
    """CreateStudio, re-sent while the new role is not in effect or, with ``refusal_settles``,
    while a just-changed policy still yields the role refusal."""
    for attempt in range(8):
        code, value = _studio_call(ctx, emr, request)
        settling = value.startswith(_TRUST_PENDING) or (refusal_settles and value == _ROLE_REFUSED)
        if code == "" or not settling:
            return code, value
        time.sleep(min(2 ** attempt, 20))
    return code, value


def _listed(emr, name: str) -> bool:
    for page in emr.get_paginator("list_studios").paginate():
        if any(s.get("Name") == name for s in page.get("Studios", [])):
            return True
    return False


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny for the service role in the workspace key's key policy makes CreateStudio
    refuse that key although the role's IAM policy grants it; without the Deny the request succeeds.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-workspace-storage-encryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    labels = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-xsvc-studiodeny-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=labels,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _delete_role(iam, r), "NoSuchEntity"))
    shape = re.fullmatch(rf"arn:(aws[a-z-]*):iam::{ctx.account}:role/{re.escape(role)}", role_arn)
    assert shape, f"CreateRole Arn {role_arn!r} is not this account's role ARN for {role!r}"
    partition = shape.group(1)
    admin_arn = f"arn:{partition}:iam::{ctx.account}:root"

    key_arn = _create_denying_key(kms, _key_policy(admin_arn, role_arn))
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_shape = rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_shape, key_arn), f"CreateKey Arn {key_arn!r} is not a key ARN here"

    bucket = ctx.unique_name("sim2real-xsvc-studiodeny-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _delete_bucket(s3, b), "NoSuchBucket"))

    iam.put_role_policy(
        RoleName=role,
        PolicyName=_ROLE_POLICY,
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

    workspace_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-studiodeny-ws-"),
        Description="sim2real studio workspace group",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda g=workspace_sg: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
    ))
    engine_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-studiodeny-engine-"),
        Description="sim2real studio engine group",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda g=engine_sg: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
    ))
    ec2.authorize_security_group_ingress(
        GroupId=engine_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": workspace_sg}]}],
    )

    base = {
        "AuthMode": "IAM", "VpcId": net.vpc_id, "SubnetIds": [net.subnet_ids[0]],
        "ServiceRole": role_arn, "WorkspaceSecurityGroupId": workspace_sg,
        "EngineSecurityGroupId": engine_sg, "DefaultS3Location": f"s3://{bucket}/notebooks/",
        "Tags": labels,
    }

    # Positive control: the same role and bucket with no workspace key.
    code, value = _studio_call_settled(
        ctx, emr, {**base, "Name": ctx.unique_name("sim2real-xsvc-studiodeny-nokey-")}
    )
    assert code == "", f"CreateStudio without a workspace key was refused: {(code, value)!r}"

    denied_name = ctx.unique_name("sim2real-xsvc-studiodeny-key-")
    denied = {**base, "Name": denied_name, "EncryptionKeyArn": key_arn}
    code, value = _studio_call_settled(ctx, emr, denied, refusal_settles=False)
    assert (code, value) == ("InvalidRequestException", _ROLE_REFUSED), (
        f"CreateStudio naming a key whose policy denies the role answered {(code, value)!r}"
    )
    assert not _listed(emr, denied_name), f"refused studio {denied_name!r} is listed"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_key_policy(admin_arn, None))
    code, value = _studio_call_settled(ctx, emr, denied)
    assert code == "", f"CreateStudio after the Deny was removed was refused: {(code, value)!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", value), f"CreateStudio StudioId {value!r}"
    studio = emr.describe_studio(StudioId=value)["Studio"]
    assert (studio.get("Name"), studio.get("EncryptionKeyArn")) == (denied_name, key_arn), (
        f"DescribeStudio Name and EncryptionKeyArn {(studio.get('Name'), studio.get('EncryptionKeyArn'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
