"""bucket-tag-condition-list-on-a-differently-tagged-twin-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-tag-condition-list-on-a-differently-tagged-twin-denied"
GROUP = "abac"
SERVICES = ["s3"]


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


def _purge(s3, bucket: str) -> None:
    """Delete the bucket's objects page by page, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _unrole(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _patient(fn, code: str, attempts: int = 10):
    """Retry ``fn`` on ``code`` alone, backing off, while a new grant or setting propagates."""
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


def _bucket(ctx, s3, prefix: str, env: str) -> str:
    """A bucket tagged env=<env> at create, with ABAC on and two objects stored."""
    name = ctx.unique_name(prefix).lower()
    conf = {"Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "env", "Value": env}]}
    # S3 refuses an explicit us-east-1 LocationConstraint, so it is sent only elsewhere.
    if ctx.region != "us-east-1":
        conf["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=name, CreateBucketConfiguration=conf)
    ctx.on_cleanup(_teardown(lambda b=name: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_abac(Bucket=name, AbacStatus={"Status": "Enabled"})
    for key in ("a.txt", "b.txt"):
        s3.put_object(Bucket=name, Key=key, Body=key.encode())
    return name


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An s3:BucketTag condition on ListBucket admits the bucket whose tag matches and refuses its twin.

    Both buckets have ABAC on; only the tag value differs, so the refusal names the condition alone.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    prod = _bucket(ctx, s3, "sim2real-tagprod-", "prod")
    dev = _bucket(ctx, s3, "sim2real-tagdev-", "dev")

    role = ctx.unique_name("sim2real-taglist-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    inline = "list-prod-tagged"
    ctx.on_cleanup(_teardown(lambda r=role, p=inline: _unrole(iam, r, p), "NoSuchEntity"))
    partition = arn.split(":")[1]
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"role ARN has the form {arn!r}"
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "s3:ListBucket",
            "Resource": [f"arn:{partition}:s3:::{prod}", f"arn:{partition}:s3:::{dev}"],
            "Condition": {"StringEquals": {"s3:BucketTag/env": "prod"}},
        }],
    }))

    session = ctx.unique_name("taglist-")
    creds = _patient(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"],
        "AccessDenied",
    )
    lister = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    listed = _patient(lambda: lister.list_objects_v2(Bucket=prod), "AccessDenied")
    keys = sorted(o["Key"] for o in listed["Contents"])
    assert keys == ["a.txt", "b.txt"], f"listing the prod-tagged bucket returned {keys!r}"

    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not "
        f"authorized to perform: s3:ListBucket on resource: \"arn:{partition}:s3:::{dev}\" "
        "because no identity-based policy allows the s3:ListBucket action"
    )
    got = _refusal(lambda: lister.list_objects_v2(Bucket=dev))
    assert got == ("AccessDenied", expected), (
        f"listing the dev-tagged twin should be refused; got {got!r}, expected {expected!r}"
    )

    again = sorted(o["Key"] for o in lister.list_objects_v2(Bucket=prod)["Contents"])
    assert again == ["a.txt", "b.txt"], f"after the refusal the prod listing returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
