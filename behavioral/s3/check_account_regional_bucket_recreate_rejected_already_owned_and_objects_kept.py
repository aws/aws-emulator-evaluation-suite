"""account-regional-bucket-recreate-rejected-already-owned-and-objects-kept."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-regional-bucket-recreate-rejected-already-owned-and-objects-kept"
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


def _empty_and_delete(s3, bucket: str) -> None:
    """Remove every object in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Creating an account-regional namespace bucket the caller already owns is refused with
    BucketAlreadyOwnedByYou, and the bucket keeps serving the object written before the retry.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html
    """
    s3 = ctx.client("s3")
    suffix = f"-{ctx.account}-{ctx.region}-an"
    bucket = ctx.unique_name("sim2real-nsown-").lower() + suffix
    request = {"Bucket": bucket, "BucketNamespace": "account-regional"}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}

    made = s3.create_bucket(**request)
    ctx.on_cleanup(_gone_ok(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    arn = made.get("BucketArn", "")
    assert re.fullmatch(rf"arn:[^:]+:s3:::{re.escape(bucket)}", arn), (
        f"the first create returned BucketArn {arn!r}, expected the ARN of {bucket!r}"
    )

    payload = b"written before the second create"
    s3.put_object(Bucket=bucket, Key="kept.txt", Body=payload)

    got = _refused(lambda: s3.create_bucket(**request))
    code, message = got
    assert code == "BucketAlreadyOwnedByYou", (
        f"re-creating an owned account-regional bucket answered {got!r}"
    )
    assert message == (
        "Your previous request to create the named bucket succeeded and you already own it."
    ), f"re-creating an owned account-regional bucket answered the message {message!r}"

    body = s3.get_object(Bucket=bucket, Key="kept.txt")["Body"].read()
    assert body == payload, f"after the refused create the object reads {body!r}, expected {payload!r}"

    def listing():
        found = []
        for page in s3.get_paginator("list_buckets").paginate(Prefix=bucket):
            found.extend((b["Name"], b.get("BucketRegion")) for b in page.get("Buckets", []))
        return found

    listed = _poll(listing, lambda v: bool(v), f"ListBuckets showing {bucket}", ctx)
    assert listed == [(bucket, ctx.region)], (
        f"ListBuckets with the bucket's name as prefix returned {listed!r}, expected one entry in "
        f"{ctx.region!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
