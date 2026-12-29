"""bucket-tag-condition-key-admits-reads-only-from-the-matching-tagged-bucket-rejected-elsewhere."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'bucket-tag-condition-key-admits-reads-only-from-the-matching-tagged-bucket-rejected-elsewhere'
GROUP = 'abac'
SERVICES = ['s3']

_TAG_KEY = "stage"
_KEY = "reports/q1.json"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _tagged_bucket(ctx, s3, stage: str) -> str:
    """A bucket tagged ``stage``, holding ``_KEY``, with ABAC enabled; deleted at the end."""
    bucket = ctx.unique_name(f"sim2real-bkttag-{stage}-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": _TAG_KEY, "Value": stage},
        {"Key": "sim2real", "Value": CHECK},
    ]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=json.dumps({"stage": stage}).encode())
    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"]
    assert status == "Enabled", f"GetBucketAbac read {status!r} after enabling ABAC on {stage!r}"
    return bucket


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role."""
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With ABAC on, an identity policy conditioned on s3:BucketTag admits GetObject from the bucket
    whose tag matches and refuses the same read from a bucket whose tag holds another value.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    released = _tagged_bucket(ctx, s3, "released")
    drafted = _tagged_bucket(ctx, s3, "draft")

    role = ctx.unique_name("sim2real-bkttag-reader-")
    policy_name = "released-stage-reads"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": ctx.account},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r, policy_name), "NoSuchEntity"))
    found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:role/{re.escape(role)}", role_arn)
    assert found, f"CreateRole returned {role_arn!r}"
    partition = found.group(1)
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": [f"arn:{partition}:s3:::{released}/*", f"arn:{partition}:s3:::{drafted}/*"],
            "Condition": {"StringEquals": {f"s3:BucketTag/{_TAG_KEY}": "released"}},
        }],
    }))

    session = ctx.unique_name("bkttag-")
    reader = ctx.client("s3", creds=_assume(ctx, role_arn, session))
    left = ctx.time_left()
    budget = 240.0 if left is None else max(20.0, min(240.0, left - 90.0))

    body = _read_when_allowed(reader, released, _KEY, budget)
    assert json.loads(body) == {"stage": "released"}, f"the matching bucket served {body!r}"

    want = (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f'perform: s3:GetObject on resource: "arn:{partition}:s3:::{drafted}/{_KEY}" because no '
        "identity-based policy allows the s3:GetObject action",
    )
    got = _refusal(lambda: reader.get_object(Bucket=drafted, Key=_KEY))
    assert got == want, f"a read from the bucket tagged 'draft' answered {got!r}, expected {want!r}"

    owner_view = json.loads(s3.get_object(Bucket=drafted, Key=_KEY)["Body"].read())
    assert owner_view == {"stage": "draft"}, f"the refused bucket's object now reads {owner_view!r}"
    again = reader.get_object(Bucket=released, Key=_KEY)["Body"].read()
    assert again == body, f"the matching bucket stopped serving the same bytes: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
