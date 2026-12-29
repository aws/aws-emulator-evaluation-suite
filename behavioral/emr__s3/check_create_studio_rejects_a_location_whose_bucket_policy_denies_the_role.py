"""create-studio-rejects-a-location-whose-bucket-policy-denies-the-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-rejects-a-location-whose-bucket-policy-denies-the-role"
GROUP = "studio-default-location"
SERVICES = ["emr", "s3"]

_ROLE_POLICY = "notebook-buckets"
_STUDIO_ID = re.compile(r"es-[A-Z0-9]{10,64}")
_DENIED_HEAD = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s). "
    "Review the policies for the service role and the resource policies for the S3 location and "
    "KMS key(s) to ensure that permission is granted. (Service: AWSEditors; Status Code: 400; "
    "Error Code: InvalidRequestException; Request ID: "
)
_DENIED_TAIL = "; Proxy: null)"
_ASSUME_HEAD = "This entity does not have permissions to assume role"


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


def _call(emr, request: dict):
    """``(response, code, message)`` of one CreateStudio call."""
    try:
        return emr.create_studio(**request), "", ""
    except ClientError as exc:
        err = exc.response["Error"]
        return None, err.get("Code", ""), err.get("Message", "")


def _studio_gone(emr, studio_id: str) -> None:
    """DeleteStudio, then read until DescribeStudio stops answering for the id."""
    emr.delete_studio(StudioId=studio_id)
    for attempt in range(40):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(min(2.0, 0.25 * (attempt + 1)))
    raise AssertionError(f"studio {studio_id} still described after DeleteStudio")


def _studio_gone_if_present(emr, studio_id: str) -> None:
    """``_studio_gone`` unless DescribeStudio already no longer answers for the id."""
    try:
        emr.describe_studio(StudioId=studio_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRequestException":
            return
        raise
    _studio_gone(emr, studio_id)


def _keep(ctx, emr, made: dict) -> dict:
    ctx.on_cleanup(lambda s=made["StudioId"]: _studio_gone_if_present(emr, s))
    return made


def _create_when_allowed(ctx, emr, request: dict) -> dict:
    """CreateStudio, re-sent while a role or policy change made moments ago has not reached EMR."""
    code = message = ""
    for attempt in range(9):
        made, code, message = _call(emr, request)
        if made is not None:
            return _keep(ctx, emr, made)
        if code != "InvalidRequestException" or not message.startswith((_DENIED_HEAD, _ASSUME_HEAD)):
            break
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"CreateStudio was still refused once the role could reach the bucket: {code} {message!r}")


def _bucket(ctx, s3, label: list, part: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-bpol-{part}-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(_teardown(lambda b=name: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": label})
    return name


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _put_policy_once_principal_resolves(s3, bucket: str, policy: str) -> None:
    """PutBucketPolicy, re-sent while S3 cannot yet resolve a role created moments ago."""
    for attempt in range(8):
        try:
            s3.put_bucket_policy(Bucket=bucket, Policy=policy)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) != ("MalformedPolicy", "Invalid principal in policy"):
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"S3 never resolved the new role as a principal of bucket {bucket!r}'s policy")


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a DefaultS3Location whose bucket policy denies the service role,
    though the role's own policy allows it and the same role is accepted on a twin bucket; once
    the bucket policy is removed, the identical request creates a studio at that location.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-service-role.html
    """
    emr = ctx.client("emr")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    label = [{"Key": "sim2real", "Value": CHECK}]

    open_bucket = _bucket(ctx, s3, label, "open")
    denied_bucket = _bucket(ctx, s3, label, "deny")

    role = ctx.unique_name("sim2real-xsvc-bpol-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=label,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}"
    )
    partition = role_arn.split(":")[1]
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_ROLE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetEncryptionConfiguration"],
                 "Resource": [f"arn:{partition}:s3:::{b}" for b in (open_bucket, denied_bucket)]},
                {"Effect": "Allow",
                 "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": [f"arn:{partition}:s3:::{b}/*" for b in (open_bucket, denied_bucket)]},
            ],
        }),
    )

    deny = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyStudioRole",
            "Effect": "Deny",
            "Principal": {"AWS": role_arn},
            "Action": "s3:*",
            "Resource": [f"arn:{partition}:s3:::{denied_bucket}",
                         f"arn:{partition}:s3:::{denied_bucket}/*"],
        }],
    })
    _put_policy_once_principal_resolves(s3, denied_bucket, deny)
    ctx.on_cleanup(_teardown(lambda b=denied_bucket: s3.delete_bucket_policy(Bucket=b), "NoSuchBucket"))

    groups = {}
    for part in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-bpol-{part}-"),
            Description=f"sim2real studio {part}",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
        )["GroupId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
        )
        groups[part] = gid

    def request(name: str, bucket: str) -> dict:
        return {
            "Name": name,
            "AuthMode": "IAM",
            "VpcId": net.vpc_id,
            "SubnetIds": [net.subnet_ids[0]],
            "ServiceRole": role_arn,
            "WorkspaceSecurityGroupId": groups["workspace"],
            "EngineSecurityGroupId": groups["engine"],
            "DefaultS3Location": f"s3://{bucket}/notebooks/",
            "Tags": label,
        }

    twin = _create_when_allowed(ctx, emr, request(ctx.unique_name("sim2real-xsvc-bpol-open-"), open_bucket))
    assert _STUDIO_ID.fullmatch(twin["StudioId"]), f"CreateStudio StudioId {twin['StudioId']!r}"

    denied_name = ctx.unique_name("sim2real-xsvc-bpol-deny-")
    code = message = ""
    for attempt in range(5):
        made, code, message = _call(emr, request(denied_name, denied_bucket))
        if made is None:
            break
        # A bucket policy written moments ago may not bind yet: drop the studio and ask again.
        _keep(ctx, emr, made)
        _studio_gone(emr, made["StudioId"])
        # poll-interval: backs off while the bucket policy reaches EMR, at most five requests
        time.sleep(min(2 ** attempt, 16))
    assert code == "InvalidRequestException", (
        f"CreateStudio on a bucket denying the role gave {code or 'acceptance'!r}, expected InvalidRequestException"
    )
    assert message.startswith(_DENIED_HEAD) and message.endswith(_DENIED_TAIL), (
        f"refusal message {message!r}, expected {_DENIED_HEAD!r}<request id>{_DENIED_TAIL!r}"
    )
    names: set[str] = set()
    token = None
    while (ctx.time_left() or 900.0) > 60:
        page = emr.list_studios(**({"Marker": token} if token else {}))
        names.update(s.get("Name", "") for s in page.get("Studios", []))
        token = page.get("Marker")
        if not token:
            break
    assert denied_name not in names, f"ListStudios shows the refused studio {denied_name!r}"

    s3.delete_bucket_policy(Bucket=denied_bucket)
    fixed = _create_when_allowed(ctx, emr, request(denied_name, denied_bucket))
    assert _STUDIO_ID.fullmatch(fixed["StudioId"]), f"CreateStudio StudioId {fixed['StudioId']!r}"
    studio = emr.describe_studio(StudioId=fixed["StudioId"])["Studio"]
    want = (denied_name, f"s3://{denied_bucket}/notebooks/")
    got = (studio.get("Name"), studio.get("DefaultS3Location"))
    assert got == want, f"DescribeStudio reports {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
