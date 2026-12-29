"""bucket-policy-deny-on-resource-tag-rejects-reads-from-the-frozen-bucket-only."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'bucket-policy-deny-on-resource-tag-rejects-reads-from-the-frozen-bucket-only'
GROUP = 'abac'
SERVICES = ['s3']

_TAG_KEY = "retention"
_KEY = "batches/0001.ndjson"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role."""
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _guarded_bucket(ctx, s3, retention: str, role_arn: str, partition: str) -> str:
    """An ABAC bucket tagged ``retention`` holding ``_KEY``, whose policy denies the role's reads
    from any bucket tagged retention=frozen; deleted at the end."""
    bucket = ctx.unique_name(f"sim2real-tagdeny-{retention}-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": _TAG_KEY, "Value": retention},
        {"Key": "sim2real", "Value": CHECK},
    ]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps({"retention": retention}).encode())
    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoReadsWhileFrozen", "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {
                "StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": "frozen"},
                "ArnEquals": {"aws:PrincipalArn": role_arn},
            },
        }],
    }))
    return bucket


def _assume(ctx, role_arn: str, session: str) -> dict:
    """Temporary credentials for ``role_arn``, retrying while a new role's trust is not yet visible."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _read_when_allowed(client, bucket: str, key: str, budget_s: float) -> bytes:
    """GetObject body once access is granted; AccessDenied is retried until ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return client.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} stayed AccessDenied for {budget_s:.0f}s: {last!r}")
        time.sleep(2)


def _refusal_when_in_force(client, bucket: str, key: str, budget_s: float) -> tuple[str, str]:
    """The refusal GetObject answers once a just-written deny is in force."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            client.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} in the frozen bucket was still readable after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy Deny conditioned on aws:ResourceTag, with ABAC on, refuses a granted role's
    GetObject from the bucket tagged retention=frozen as an explicit resource-policy deny, while the
    same policy on a bucket tagged otherwise lets the role read.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    found = re.fullmatch(rf"arn:([^:]+):(?:sts|iam)::{ctx.account}:\S+", caller)
    assert found, f"GetCallerIdentity returned {caller!r}"
    partition = found.group(1)
    role = ctx.unique_name("sim2real-tagdeny-reader-")
    # The bucket policies name the role before it exists, so a fresh role's grant is in force sooner.
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    frozen = _guarded_bucket(ctx, s3, "frozen", role_arn, partition)
    rolling = _guarded_bucket(ctx, s3, "rolling", role_arn, partition)

    policy_name = "batch-reads"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": ctx.account},
        "Action": "sts:AssumeRole",
    }]}
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r, policy_name), "NoSuchEntity"))
    assert created == role_arn, f"CreateRole returned {created!r}, not the ARN the policies name"
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": [f"arn:{partition}:s3:::{frozen}/*", f"arn:{partition}:s3:::{rolling}/*"],
        }],
    }))

    session = ctx.unique_name("tagdeny-")
    reader = ctx.client("s3", creds=_assume(ctx, created, session))
    left = ctx.time_left()
    budget = 240.0 if left is None else max(20.0, min(240.0, (left - 90.0) / 2))

    # The twin under the same bucket policy proves the role's grant is in force.
    body = _read_when_allowed(reader, rolling, _KEY, budget)
    assert json.loads(body) == {"retention": "rolling"}, f"the rolling bucket served {body!r}"

    want = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f'perform: s3:GetObject on resource: "arn:{partition}:s3:::{frozen}/{_KEY}" with an explicit '
        "deny in a resource-based policy",
    )
    got = _refusal_when_in_force(reader, frozen, _KEY, budget)
    assert got == want, f"the role's read from the frozen bucket answered {got!r}, expected {want!r}"

    owner_view = json.loads(s3.get_object(Bucket=frozen, Key=_KEY)["Body"].read())
    assert owner_view == {"retention": "frozen"}, f"the frozen object reads {owner_view!r} to its owner"
    again = reader.get_object(Bucket=rolling, Key=_KEY)["Body"].read()
    assert again == body, f"the rolling bucket stopped serving the role: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
