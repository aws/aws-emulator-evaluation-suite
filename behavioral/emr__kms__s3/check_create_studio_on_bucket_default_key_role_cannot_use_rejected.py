"""create-studio-on-bucket-default-key-role-cannot-use-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-on-bucket-default-key-role-cannot-use-rejected"
GROUP = "studio-bucket-encryption"
SERVICES = ["emr", "kms", "s3"]

_INLINE = "studio-bucket-access"
_REQUEST_ID = re.compile(r"Request ID: [^;]*;")
_LOCATION_REFUSED = (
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


def _studio_deleted(emr, studio_id: str) -> None:
    emr.delete_studio(StudioId=studio_id)
    for _ in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"studio {studio_id!r} outlived its DeleteStudio")


def _bucket_deleted(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _role_deleted(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_INLINE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _studio(ctx, emr, request: dict) -> tuple[str, str]:
    """``("", studio_id)`` when CreateStudio accepts (delete registered), else (code, message)."""
    try:
        studio_id = emr.create_studio(**request)["StudioId"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), _REQUEST_ID.sub("Request ID: <id>;", err.get("Message", ""))
    ctx.on_cleanup(lambda sid=studio_id: _studio_deleted(emr, sid))
    return "", studio_id


def _studio_once_settled(ctx, emr, request: dict, refusal_settles: bool = True) -> tuple[str, str]:
    """CreateStudio, re-sent while the new role is not in effect or, with ``refusal_settles``,
    while a just-made role or bucket change still yields the refusal."""
    for attempt in range(8):
        code, value = _studio(ctx, emr, request)
        settling = value.startswith(_TRUST_PENDING) or (
            refusal_settles and value == _LOCATION_REFUSED
        )
        if code == "" or not settling:
            return code, value
        time.sleep(min(2 ** attempt, 20))
    return code, value


def _is_listed(emr, name: str) -> bool:
    for page in emr.get_paginator("list_studios").paginate():
        if any(s.get("Name") == name for s in page.get("Studios", [])):
            return True
    return False


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a DefaultS3Location whose bucket default-encrypts with a KMS key the
    service role may not use; once that bucket's default is SSE-S3 the identical request succeeds.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-service-role.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html
    """
    emr = ctx.client("emr")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    owner_tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket_key = kms.create_key(
        Description="sim2real bucket default key outside the studio role's grant",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=bucket_key: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", bucket_key
    )
    assert key_shape, f"CreateKey Arn {bucket_key!r} is not a key ARN of this account and Region"
    partition = key_shape.group(1)

    region_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    plain_bucket = ctx.unique_name("sim2real-xsvc-studiosse-a-").lower()[:63]
    s3.create_bucket(Bucket=plain_bucket, **region_args)
    ctx.on_cleanup(_teardown(lambda b=plain_bucket: _bucket_deleted(s3, b), "NoSuchBucket"))
    kms_bucket = ctx.unique_name("sim2real-xsvc-studiosse-k-").lower()[:63]
    s3.create_bucket(Bucket=kms_bucket, **region_args)
    ctx.on_cleanup(_teardown(lambda b=kms_bucket: _bucket_deleted(s3, b), "NoSuchBucket"))
    s3.put_bucket_encryption(
        Bucket=kms_bucket,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": bucket_key}}]},
    )
    rule = s3.get_bucket_encryption(Bucket=kms_bucket)["ServerSideEncryptionConfiguration"][
        "Rules"][0]["ApplyServerSideEncryptionByDefault"]
    assert (rule.get("SSEAlgorithm"), rule.get("KMSMasterKeyID")) == ("aws:kms", bucket_key), (
        f"GetBucketEncryption default rule {rule!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-studiosse-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=owner_tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _role_deleted(iam, r), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), f"CreateRole Arn {role_arn!r} is not this account's role ARN for {role!r}"
    both = [plain_bucket, kms_bucket]
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_INLINE,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": [f"arn:{partition}:s3:::{b}" for b in both]},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": [f"arn:{partition}:s3:::{b}/*" for b in both]},
            ],
        }),
    )

    groups = []
    for role_of_group in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-studiosse-{role_of_group}-"),
            Description=f"sim2real studio {role_of_group} access",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": owner_tag}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(
            lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"
        ))
        groups.append(gid)
    workspace_group, engine_group = groups
    ec2.authorize_security_group_ingress(
        GroupId=engine_group,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
                        "UserIdGroupPairs": [{"GroupId": workspace_group}]}],
    )

    def studio_request(bucket: str, name: str) -> dict:
        return {
            "Name": name, "AuthMode": "IAM", "VpcId": net.vpc_id,
            "SubnetIds": [net.subnet_ids[0]], "ServiceRole": role_arn,
            "WorkspaceSecurityGroupId": workspace_group, "EngineSecurityGroupId": engine_group,
            "DefaultS3Location": f"s3://{bucket}/studio/", "Tags": owner_tag,
        }

    # Positive control: the same role on a bucket with the SSE-S3 default.
    code, value = _studio_once_settled(
        ctx, emr, studio_request(plain_bucket, ctx.unique_name("sim2real-xsvc-studiosse-a-"))
    )
    assert code == "", f"CreateStudio on the SSE-S3 bucket was refused: {(code, value)!r}"

    target_name = ctx.unique_name("sim2real-xsvc-studiosse-k-")
    target = studio_request(kms_bucket, target_name)
    code, value = _studio_once_settled(ctx, emr, target, refusal_settles=False)
    assert (code, value) == ("InvalidRequestException", _LOCATION_REFUSED), (
        f"CreateStudio on a bucket whose default key the role may not use answered {(code, value)!r}"
    )
    assert not _is_listed(emr, target_name), f"refused studio {target_name!r} is listed"

    s3.put_bucket_encryption(
        Bucket=kms_bucket,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "AES256"}}]},
    )
    code, value = _studio_once_settled(ctx, emr, target)
    assert code == "", f"CreateStudio after the bucket default became SSE-S3 was refused: {(code, value)!r}"
    assert re.fullmatch(r"es-[A-Z0-9]+", value), f"CreateStudio StudioId {value!r}"
    studio = emr.describe_studio(StudioId=value)["Studio"]
    assert (studio.get("Name"), studio.get("DefaultS3Location")) == (
        target_name, f"s3://{kms_bucket}/studio/"
    ), f"DescribeStudio Name and DefaultS3Location {(studio.get('Name'), studio.get('DefaultS3Location'))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
