"""head-object-missing-key-answers-forbidden-without-list-bucket-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "head-object-missing-key-answers-forbidden-without-list-bucket-rejected"
GROUP = "permission"
SERVICES = ["s3"]

_PRESENT_KEY = "inventory/present.txt"
_ABSENT_KEY = "inventory/absent.txt"
_PRESENT_BODY = b"head-me"


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            gone = s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
            if gone.get("Errors"):
                raise RuntimeError(f"objects left behind in the bucket: {gone['Errors'][:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_policy(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
            raise


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _head_status(s3, bucket: str, key: str) -> int:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]
    return 200


def _await_head_status(ctx, s3, bucket: str, key: str, want: int) -> None:
    """Re-read HEAD of ``key`` until it answers ``want``: a bucket policy change propagates."""
    deadline = time.monotonic() + min(30.0, max(10.0, ctx.time_left() - 30.0))
    seen = None
    for _ in range(15):
        seen = _head_status(s3, bucket, key)
        if seen == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == want, f"HEAD {key!r} answered {seen!r}, never {want} after the policy change"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """HEAD of a missing key is 404 Not Found while the caller may list the bucket and 403
    Forbidden once s3:ListBucket is denied, so a missing key is not revealed; a present key
    still answers 200, and lifting the deny restores the 404.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-headperm-").lower()[:63]
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    s3.put_object(Bucket=bucket, Key=_PRESENT_KEY, Body=_PRESENT_BODY)

    # Positive control: with list permission the missing key is reported as not found.
    head = s3.head_object(Bucket=bucket, Key=_PRESENT_KEY)
    assert head["ContentLength"] == len(_PRESENT_BODY), f"HEAD of the present key: {head!r}"
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_ABSENT_KEY))
    assert missing == ("404", "Not Found"), f"HEAD of the missing key with ListBucket: {missing!r}"

    # Break exactly one thing: deny s3:ListBucket on this bucket to this account's principals.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyListing",
                "Effect": "Deny",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "s3:ListBucket",
                "Resource": f"arn:aws:s3:::{bucket}",
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ctx.on_cleanup(lambda b=bucket: _drop_policy(s3, b))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    actions = [st.get("Action") for st in stored["Statement"]]
    assert actions == ["s3:ListBucket"], f"stored bucket policy actions: {actions!r}"

    _await_head_status(ctx, s3, bucket, _ABSENT_KEY, 403)
    hidden = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_ABSENT_KEY))
    assert hidden == ("403", "Forbidden"), f"HEAD of the missing key without ListBucket: {hidden!r}"

    # The deny withholds only existence information: the present key is still readable.
    still = s3.head_object(Bucket=bucket, Key=_PRESENT_KEY)
    assert still["ETag"] == head["ETag"], (
        f"HEAD of the present key under the deny: ETag {still.get('ETag')!r}, was {head['ETag']!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_PRESENT_KEY)["Body"].read()
    assert body == _PRESENT_BODY, f"GET of the present key under the deny returned {body!r}"

    # Restore: with the deny lifted, the identical HEAD is a 404 again and listing works.
    s3.delete_bucket_policy(Bucket=bucket)
    _await_head_status(ctx, s3, bucket, _ABSENT_KEY, 404)
    again = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_ABSENT_KEY))
    assert again == ("404", "Not Found"), f"HEAD of the missing key after the restore: {again!r}"
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    assert keys == [_PRESENT_KEY], f"listing after the restore: {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
