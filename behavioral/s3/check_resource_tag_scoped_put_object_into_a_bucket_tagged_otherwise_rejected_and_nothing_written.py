"""resource-tag-scoped-put-object-into-a-bucket-tagged-otherwise-rejected-and-nothing-written."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-tag-scoped-put-object-into-a-bucket-tagged-otherwise-rejected-and-nothing-written'
GROUP = 'abac'
SERVICES = ['s3']

_TAG_KEY = "env"
_KEY = "uploads/build-17.txt"
_BODY = b"artifact written by a tag-scoped role\n"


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


def _env_bucket(ctx, s3, env: str) -> str:
    """An empty ABAC bucket tagged env=``env``; deleted at the end."""
    bucket = ctx.unique_name(f"sim2real-tagput-{env}-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": _TAG_KEY, "Value": env},
        {"Key": "sim2real", "Value": CHECK},
    ]})
    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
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


def _write_when_allowed(client, bucket: str, budget_s: float) -> dict:
    """PutObject response once the grant admits the write; AccessDenied is retried until the budget."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return client.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"PutObject stayed AccessDenied for {budget_s:.0f}s: {last!r}")
        time.sleep(2)


def _denied(ctx, partition: str, role: str, session: str, action: str, resource: str) -> tuple[str, str]:
    """The AccessDenied S3 answers when no identity policy statement allows ``action``."""
    return (
        "AccessDenied",
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f'perform: {action} on resource: "{resource}" because no identity-based policy allows '
        f"the {action} action",
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A role granted PutObject and ListBucket on aws:ResourceTag/env=sandbox writes and lists in the
    sandbox ABAC bucket; the same calls on a bucket tagged env=prod are refused with AccessDenied,
    and the refused write leaves no object there.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sandbox = _env_bucket(ctx, s3, "sandbox")
    prod = _env_bucket(ctx, s3, "prod")

    role = ctx.unique_name("sim2real-tagput-writer-")
    policy_name = "sandbox-writes"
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
    only_sandbox = {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": "sandbox"}}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:PutObject", "Condition": only_sandbox,
             "Resource": [f"arn:{partition}:s3:::{sandbox}/*", f"arn:{partition}:s3:::{prod}/*"]},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Condition": only_sandbox,
             "Resource": [f"arn:{partition}:s3:::{sandbox}", f"arn:{partition}:s3:::{prod}"]},
        ],
    }))

    session = ctx.unique_name("tagput-")
    writer = ctx.client("s3", creds=_assume(ctx, role_arn, session))
    left = ctx.time_left()
    budget = 240.0 if left is None else max(20.0, min(240.0, left - 90.0))

    _write_when_allowed(writer, sandbox, budget)
    stored = s3.get_object(Bucket=sandbox, Key=_KEY)["Body"].read()
    assert stored == _BODY, f"the sandbox write stored {stored!r}"
    listed = [o["Key"] for o in writer.list_objects_v2(Bucket=sandbox).get("Contents", [])]
    assert listed == [_KEY], f"the role listed the sandbox bucket as {listed!r}"

    got = _refusal(lambda: writer.put_object(Bucket=prod, Key=_KEY, Body=_BODY))
    want = _denied(ctx, partition, role, session, "s3:PutObject", f"arn:{partition}:s3:::{prod}/{_KEY}")
    assert got == want, f"PutObject into the prod-tagged bucket answered {got!r}, expected {want!r}"
    absent = _refusal(lambda: s3.head_object(Bucket=prod, Key=_KEY))
    assert absent == ("404", "Not Found"), f"after the refused write HeadObject answered {absent!r}"

    got = _refusal(lambda: writer.list_objects_v2(Bucket=prod))
    want = _denied(ctx, partition, role, session, "s3:ListBucket", f"arn:{partition}:s3:::{prod}")
    assert got == want, f"ListObjectsV2 on the prod-tagged bucket answered {got!r}, expected {want!r}"
    owner_listing = s3.list_objects_v2(Bucket=prod).get("KeyCount")
    assert owner_listing == 0, f"the prod bucket holds {owner_listing!r} keys after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
