"""bucket-resource-tag-grant-ignored-until-abac-is-enabled-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-resource-tag-grant-ignored-until-abac-is-enabled-rejected"
GROUP = "abac"
SERVICES = ["s3"]

_TEAM = "ledger"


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


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _with_backoff(fn, code: str, attempts: int = 10):
    """Call ``fn`` until it stops raising ``code`` (a grant still reaching S3 or STS)."""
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


def _until_refused(fn, attempts: int = 10) -> tuple[str, str]:
    """Repeat ``fn`` until S3 refuses it, returning ``(code, message)``; raise if it never does."""
    for attempt in range(attempts):
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the call was still allowed after {attempts} attempts")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An identity grant keyed on the bucket's aws:ResourceTag matches only while bucket ABAC is on.

    With ABAC off the same role is refused GetObject; enabling it grants, disabling it refuses again.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-abacoff-").lower()
    conf = {"Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": _TEAM}]}
    # S3 refuses an explicit us-east-1 LocationConstraint, so it is sent only elsewhere.
    if ctx.region != "us-east-1":
        conf["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=conf)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))

    s3.put_object(Bucket=bucket, Key="open/doc.txt", Body=b"open-body")
    s3.put_object(Bucket=bucket, Key="gated/doc.txt", Body=b"gated-body")

    status = s3.get_bucket_abac(Bucket=bucket).get("AbacStatus", {}).get("Status")
    assert status != "Enabled", f"a new bucket reported ABAC {status!r} before it was enabled"

    role = ctx.unique_name("sim2real-abacoff-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    policy = "read-by-bucket-tag"
    ctx.on_cleanup(_teardown(lambda r=role, p=policy: _drop_role(iam, r, p), "NoSuchEntity"))
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"role ARN has the form {arn!r}"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Open", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/open/*"},
            {"Sid": "Gated", "Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/gated/*",
             "Condition": {"StringEquals": {"aws:ResourceTag/team": _TEAM}}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(grant))

    session = ctx.unique_name("abacoff-")
    creds = _with_backoff(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"],
        "AccessDenied",
    )
    reader = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    open_body = _with_backoff(
        lambda: reader.get_object(Bucket=bucket, Key="open/doc.txt")["Body"].read(),
        "AccessDenied",
    )
    assert open_body == b"open-body", f"the unconditioned read returned {open_body!r}"

    gated_key = "gated/doc.txt"
    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not "
        f"authorized to perform: s3:GetObject on resource: \"arn:{partition}:s3:::{bucket}/"
        f"{gated_key}\" because no identity-based policy allows the s3:GetObject action"
    )
    got = _refusal(lambda: reader.get_object(Bucket=bucket, Key=gated_key))
    assert got == ("AccessDenied", expected), (
        f"with ABAC off the bucket-tag grant should not match; got {got!r}, expected {expected!r}"
    )

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"]
    assert status == "Enabled", f"GetBucketAbac read {status!r} after enabling"

    gated_body = _with_backoff(
        lambda: reader.get_object(Bucket=bucket, Key=gated_key)["Body"].read(),
        "AccessDenied",
    )
    assert gated_body == b"gated-body", f"the tag-gated read returned {gated_body!r} with ABAC on"

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Disabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"]
    assert status == "Disabled", f"GetBucketAbac read {status!r} after disabling"

    got = _until_refused(lambda: reader.get_object(Bucket=bucket, Key=gated_key))
    assert got == ("AccessDenied", expected), (
        f"with ABAC off again the grant should stop matching; got {got!r}, expected {expected!r}"
    )
    still_open = reader.get_object(Bucket=bucket, Key="open/doc.txt")["Body"].read()
    assert still_open == b"open-body", f"the unconditioned read now returned {still_open!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
