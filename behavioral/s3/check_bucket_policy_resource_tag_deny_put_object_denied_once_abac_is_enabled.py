"""bucket-policy-resource-tag-deny-put-object-denied-once-abac-is-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-resource-tag-deny-put-object-denied-once-abac-is-enabled"
GROUP = "abac"
SERVICES = ["s3"]

_STAGE = "frozen"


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


def _empty_then_delete(s3, bucket: str) -> None:
    """Remove each stored object, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _retrying(fn, code: str, attempts: int = 10):
    """Call ``fn``, retrying only ``code`` while a new role reaches its reader, with backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _status(s3, bucket: str, key: str) -> int:
    """HTTP status of HeadObject on ``key``: 200 when stored, 404 when absent."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]
    return 200


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket-policy Deny conditioned on the bucket's aws:ResourceTag stays inert while ABAC is off.

    Once ABAC is on, PutObject is refused as an explicit deny and writes nothing; turning it off lets writes in.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-abacdeny-").lower()
    conf = {"Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": _STAGE}]}
    # S3 refuses an explicit us-east-1 LocationConstraint, so it is sent only elsewhere.
    if ctx.region != "us-east-1":
        conf["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=conf)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_then_delete(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-abacdeny-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    inline = "write-objects"
    ctx.on_cleanup(_teardown(lambda r=role, p=inline: _remove_role(iam, r, p), "NoSuchEntity"))
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"role ARN has the form {arn!r}"
    objects = f"arn:{partition}:s3:::{bucket}/*"
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": objects}],
    }))

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "FreezeTaggedBucket", "Effect": "Deny", "Principal": {"AWS": arn},
            "Action": "s3:PutObject", "Resource": objects,
            "Condition": {"StringEquals": {"aws:ResourceTag/stage": _STAGE}},
        }],
    }
    # A bucket policy naming a role created moments ago is refused until IAM publishes it.
    _retrying(lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny)), "MalformedPolicy")

    session = ctx.unique_name("abacdeny-")
    creds = _retrying(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"],
        "AccessDenied",
    )
    writer = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    _retrying(lambda: writer.put_object(Bucket=bucket, Key="before.txt", Body=b"b"), "AccessDenied")
    assert _status(s3, bucket, "before.txt") == 200, "the write made while ABAC was off is not stored"

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"]
    assert status == "Enabled", f"GetBucketAbac read {status!r} after enabling"

    refused_key, got = None, None
    for attempt in range(10):
        key = f"during-{attempt}.txt"
        try:
            writer.put_object(Bucket=bucket, Key=key, Body=b"d")
        except ClientError as exc:
            refused_key = key
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(min(2 ** attempt, 8))
    assert refused_key is not None, "PutObject was still allowed 10 times after ABAC was enabled"
    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not "
        f"authorized to perform: s3:PutObject on resource: \"arn:{partition}:s3:::{bucket}/"
        f"{refused_key}\" with an explicit deny in a resource-based policy"
    )
    assert got == ("AccessDenied", expected), f"expected {expected!r}, got {got!r}"
    absent = _status(s3, bucket, refused_key)
    assert absent == 404, f"the refused write left {refused_key!r} readable (HeadObject {absent})"

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Disabled"})
    _retrying(lambda: writer.put_object(Bucket=bucket, Key=refused_key, Body=b"a"), "AccessDenied")
    body = s3.get_object(Bucket=bucket, Key=refused_key)["Body"].read()
    assert body == b"a", f"the write after ABAC was disabled stored {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
