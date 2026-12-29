"""object-tags-do-not-satisfy-a-bucket-resource-tag-condition-get-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tags-do-not-satisfy-a-bucket-resource-tag-condition-get-denied"
GROUP = "abac"
SERVICES = ["s3"]

_BUCKET_OWNER_TEAM = "ops"
_OBJECT_TEAM = "ledger"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    """Delete each object the bucket holds, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for row in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=row["Key"])
    s3.delete_bucket(Bucket=bucket)


def _clear_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _settled(fn, code: str, attempts: int = 10):
    """Call ``fn``, retrying only ``code`` with backoff while a new role or setting propagates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under bucket ABAC, aws:ResourceTag on GetObject reads the bucket's tags, not the object's.

    An object tag equal to the condition does not grant; s3:ExistingObjectTag and the bucket's own tag do.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-objtagabac-").lower()
    conf = {"Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": _BUCKET_OWNER_TEAM}]}
    # S3 refuses an explicit us-east-1 LocationConstraint, so it is sent only elsewhere.
    if ctx.region != "us-east-1":
        conf["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=conf)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})

    for prefix in ("by-bucket", "by-object-key", "by-resource-tag"):
        s3.put_object(Bucket=bucket, Key=f"{prefix}/item.txt", Body=prefix.encode(),
                      Tagging=f"team={_OBJECT_TEAM}")
    stored = s3.get_object_tagging(Bucket=bucket, Key="by-resource-tag/item.txt")["TagSet"]
    assert stored == [{"Key": "team", "Value": _OBJECT_TEAM}], f"the object holds tags {stored!r}"

    role = ctx.unique_name("sim2real-objtagabac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    inline = "read-by-tag-source"
    ctx.on_cleanup(_teardown(lambda r=role, p=inline: _clear_role(iam, r, p), "NoSuchEntity"))
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"role ARN has the form {arn!r}"
    base = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "BucketTag", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"{base}/by-bucket/*",
             "Condition": {"StringEquals": {"aws:ResourceTag/team": _BUCKET_OWNER_TEAM}}},
            {"Sid": "ObjectTag", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"{base}/by-object-key/*",
             "Condition": {"StringEquals": {"s3:ExistingObjectTag/team": _OBJECT_TEAM}}},
            {"Sid": "ObjectValueAsResourceTag", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"{base}/by-resource-tag/*",
             "Condition": {"StringEquals": {"aws:ResourceTag/team": _OBJECT_TEAM}}},
        ],
    }))

    session = ctx.unique_name("objtagabac-")
    creds = _settled(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"],
        "AccessDenied",
    )
    reader = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    by_bucket = _settled(
        lambda: reader.get_object(Bucket=bucket, Key="by-bucket/item.txt")["Body"].read(),
        "AccessDenied",
    )
    assert by_bucket == b"by-bucket", f"the bucket-tag grant read {by_bucket!r}"
    by_object = reader.get_object(Bucket=bucket, Key="by-object-key/item.txt")["Body"].read()
    assert by_object == b"by-object-key", f"the existing-object-tag grant read {by_object!r}"

    key = "by-resource-tag/item.txt"
    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not "
        f"authorized to perform: s3:GetObject on resource: \"{base}/{key}\" "
        "because no identity-based policy allows the s3:GetObject action"
    )
    got = _refusal(lambda: reader.get_object(Bucket=bucket, Key=key))
    assert got == ("AccessDenied", expected), (
        f"the object's own tag should not satisfy aws:ResourceTag; got {got!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
