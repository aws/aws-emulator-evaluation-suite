"""inactive-access-key-is-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inactive-access-key-is-refused"
GROUP = "access-key-auth"
SERVICES = ["s3", "iam"]

_OBJECT_KEY = "directory/known-file.txt"
_OBJECT_BODY = b"readable by an active key only"
# One deadline shared by every IAM-propagation wait in the check, so their sum stays bounded;
# _budget_s caps it further by the run's remaining time.
_PROPAGATION_DEADLINE_S = 240.0
_MARK = [{"Key": "sim2real", "Value": CHECK}]
_SIG_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)
_UNKNOWN_KEY_MESSAGE = "The AWS Access Key Id you provided does not exist in our records."
# AWS's published example secret access key (from its documentation); it belongs to no account.
_WRONG_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def _error(fn) -> tuple:
    """Call fn(); return the ClientError (Code, Message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"expected the call to be refused, but it succeeded with HTTP {_status(result)}"
    )


def _status(response) -> int:
    """The HTTP status of a successful SDK response (never the whole response)."""
    return response["ResponseMetadata"]["HTTPStatusCode"]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the run's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the run's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_read(ctx, client, bucket: str, key: str, body: bytes, deadline: float) -> None:
    """Poll GetObject until it returns `body`; raise at `deadline` (TimeoutError when the run
    budget, not the propagation deadline, ended the wait).

    A brand-new IAM user, key, or inline policy is eventually consistent and exposes no condition
    to poll, so the first successful read is the only observable and it is retried, not slept on.
    """
    last = None
    while time.monotonic() < deadline:
        try:
            got = client.get_object(Bucket=bucket, Key=key)["Body"].read()
            if got == body:
                return
            last = f"body {got!r}"
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last not in ("AccessDenied", "InvalidAccessKeyId", "SignatureDoesNotMatch"):
                raise
        time.sleep(2.0)
    if _budget_spent(ctx):
        raise TimeoutError(
            f"the active key's read of {key!r}: the run budget ended first; not graded"
        )
    raise AssertionError(
        f"the active key never read {key!r} before the propagation deadline; last observation "
        f"{last!r}"
    )


def _poll_refused(ctx, fn, code: str, message: str, deadline: float, reason: str) -> None:
    """Poll fn() until it is refused with exactly (`code`, `message`); raise at `deadline`
    (TimeoutError when the run budget ended the wait). Tolerates the call still succeeding while
    a status change propagates."""
    last = None
    while time.monotonic() < deadline:
        try:
            last = f"succeeded with HTTP {_status(fn())}"
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got == (code, message):
                return
            last = got
        time.sleep(2.0)
    if _budget_spent(ctx):
        raise TimeoutError(f"{reason}: the run budget ended first; not graded")
    raise AssertionError(
        f"{reason}: not refused with {code!r} {message!r} before the propagation deadline; last "
        f"observation {last!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:api", "cap:c1")
def run(ctx) -> None:
    """An Active access key reads the object; the same key id signed with a wrong secret is
    refused with SignatureDoesNotMatch, and once the key is set Inactive its GetObject is refused
    with InvalidAccessKeyId.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_OBJECT_KEY, Body=_OBJECT_BODY)

    user = ctx.unique_name("sim2real-behav-inakey-u-")
    iam.create_user(UserName=user, Path="/", Tags=_MARK)
    ctx.on_cleanup(lambda: _delete_user_completely(iam, user))
    iam.put_user_policy(
        UserName=user,
        PolicyName="s3-get-object",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }],
        }),
    )
    key1 = iam.create_access_key(UserName=user)["AccessKey"]
    akid1 = key1["AccessKeyId"]
    client1 = ctx.client("s3", creds={
        "aws_access_key_id": akid1,
        "aws_secret_access_key": key1["SecretAccessKey"],
    })
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_DEADLINE_S)

    # POSITIVE CONTROL: the active key reads, so each refusal below is attributable to the secret
    # or to the key's status, not to a user, policy or key that has not propagated yet.
    _poll_read(ctx, client1, bucket, _OBJECT_KEY, _OBJECT_BODY, deadline)

    # NEGATIVE 1: the valid, active key id with a wrong secret -> SignatureDoesNotMatch.
    wrong = ctx.client("s3", creds={
        "aws_access_key_id": akid1,
        "aws_secret_access_key": _WRONG_SECRET,
    })
    got = _error(lambda: wrong.get_object(Bucket=bucket, Key=_OBJECT_KEY))
    assert got == ("SignatureDoesNotMatch", _SIG_MISMATCH), (
        f"the wrong secret gave {got!r}, expected ('SignatureDoesNotMatch', {_SIG_MISMATCH!r})"
    )

    # NEGATIVE 2: deactivate the key -> InvalidAccessKeyId once the flip propagates.
    iam.update_access_key(UserName=user, AccessKeyId=akid1, Status="Inactive")
    _poll_refused(
        ctx, lambda: client1.get_object(Bucket=bucket, Key=_OBJECT_KEY),
        "InvalidAccessKeyId", _UNKNOWN_KEY_MESSAGE, deadline,
        "an Inactive access key's GetObject",
    )


def _delete_user_completely(iam, user: str) -> None:
    """Delete the user's keys and inline policies, then the user; NotFound means already gone."""
    try:
        for meta in iam.list_access_keys(UserName=user).get("AccessKeyMetadata", []):
            _quiet(lambda: iam.delete_access_key(UserName=user, AccessKeyId=meta["AccessKeyId"]))
        for name in iam.list_user_policies(UserName=user).get("PolicyNames", []):
            _quiet(lambda: iam.delete_user_policy(UserName=user, PolicyName=name))
        iam.delete_user(UserName=user)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchEntity", "NoSuchEntityException"):
            raise


def _quiet(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchEntity", "NoSuchEntityException"):
            raise


def _purge(s3, bucket: str) -> None:
    """Empty the bucket, then delete it; a NoSuchBucket is treated as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    """Create a private, tagged bucket of this check's own and register its teardown."""
    name = ctx.unique_name("sim2real-behav-inakey-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _purge(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
