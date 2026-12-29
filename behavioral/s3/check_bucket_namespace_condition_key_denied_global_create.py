"""bucket-namespace-condition-key-denied-global-create."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-namespace-condition-key-denied-global-create"
GROUP = "bucket-namespace"
SERVICES = ["s3"]


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo``; only the listed not-found codes count as already removed."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


def _poll(read, done, what: str, ctx, cap: float = 60.0):
    """Read until ``done(value)`` holds, within the check's budget; raise naming the last value."""
    left = ctx.time_left()
    limit = cap if left is None else max(5.0, min(cap, left - 30.0))
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(1.0)


def _refused(call) -> tuple:
    """(code, message) of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    status = answer.get("ResponseMetadata", {}).get("HTTPStatusCode")
    raise AssertionError(f"the request was accepted with HTTP {status!r}")


def _until_allowed(call, attempts: int = 10):
    """Run ``call``, retrying only AccessDenied while a new role and its policy propagate."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _head_status(s3, bucket: str) -> str:
    """The HTTP status HeadBucket answers for ``bucket``, as a string."""
    try:
        return str(s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"])
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _create_args(ctx, bucket: str, **extra) -> dict:
    args = {"Bucket": bucket, **extra}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return args


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy denying s3:CreateBucket unless s3:x-amz-bucket-namespace is account-regional lets
    the principal create an account-regional bucket and refuses its global-namespace create.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    prefix = ctx.unique_name("sim2real-nscond-").lower()
    regional = f"{prefix}-{ctx.account}-{ctx.region}-an"
    plain = f"{prefix}-g"

    role_name = ctx.unique_name("sim2real-nscond-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{sts.get_caller_identity()['Arn'].split(':')[1]}:iam::{ctx.account}:root"},
    }]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_gone_ok(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:CreateBucket",
         "Resource": f"arn:{partition}:s3:::{prefix}-*"},
        {"Effect": "Deny", "Action": "s3:CreateBucket", "Resource": "*",
         "Condition": {"StringNotEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="namespace-guard",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda n=role_name: iam.delete_role_policy(
        RoleName=n, PolicyName="namespace-guard"), "NoSuchEntity"))

    granted = _until_allowed(lambda: sts.assume_role(
        RoleArn=role["Arn"], RoleSessionName="namespace-guard")["Credentials"])
    creds = {"aws_access_key_id": granted["AccessKeyId"],
             "aws_secret_access_key": granted["SecretAccessKey"],
             "aws_session_token": granted["SessionToken"]}
    guarded = ctx.client("s3", creds=creds)
    caller = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]

    # Both deletes registered before either create, so an unexpected acceptance is removed too.
    ctx.on_cleanup(_gone_ok(lambda b=plain: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    ctx.on_cleanup(_gone_ok(lambda b=regional: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    _until_allowed(lambda: guarded.create_bucket(
        **_create_args(ctx, regional, BucketNamespace="account-regional")))
    made = _poll(lambda: _head_status(s3, regional), lambda v: v == "200",
                 f"HeadBucket on {regional}", ctx)
    assert made == "200", f"the account-regional bucket the policy allows reads HeadBucket {made!r}"

    got = _refused(lambda: guarded.create_bucket(**_create_args(ctx, plain)))
    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:CreateBucket on resource: "
            f"\"arn:{partition}:s3:::{plain}\" with an explicit deny in an identity-based policy")
    assert got == want, f"the global-namespace create answered {got!r}, expected {want!r}"
    absent = _head_status(s3, plain)
    assert absent == "404", f"after the denied create HeadBucket gave {absent!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
