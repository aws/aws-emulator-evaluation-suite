"""storage-class-condition-denies-archive-class-writes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-class-condition-denies-archive-class-writes-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

_ARCHIVE_CLASSES = ["GLACIER", "DEEP_ARCHIVE"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success fails the check, naming it."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Drop the bucket policy, every object, then the bucket itself."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise AssertionError(f"objects left behind in the bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _until_denied(ctx, attempt, cap_s: float = 30.0) -> None:
    """Re-send ``attempt(n)`` on fresh throwaway keys until two answers in a row are AccessDenied,
    so a just-written bucket policy is in force before the graded request."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + budget
    streak, n, last = 0, 0, None
    while streak < 2:
        n += 1
        try:
            last = ("accepted", attempt(n))
            streak = 0
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            streak = streak + 1 if last[0] == "AccessDenied" else 0
        if streak < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"the bucket policy never took effect in {budget:.0f}s: {last!r}")
            time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:PutObject for an archive s3:x-amz-storage-class refuses an upload
    and a copy that request GLACIER, while STANDARD_IA and a write naming no class are stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/security_iam_service-with-iam.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    bucket = ctx.unique_name("sim2real-behav-scls-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoArchiveClassWrites",
            "Effect": "Deny",
            "Principal": {"AWS": ctx.account},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"s3:x-amz-storage-class": _ARCHIVE_CLASSES}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    _until_denied(ctx, lambda n: s3.put_object(
        Bucket=bucket, Key=f"warmup/{n}", Body=b"w", StorageClass="DEEP_ARCHIVE"))

    def denial(key: str):
        return ("AccessDenied",
                f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
                f'"arn:aws:s3:::{bucket}/{key}" with an explicit deny in a resource-based policy')

    got = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key="archive.bin", Body=b"cold bytes", StorageClass="GLACIER"))
    assert got == denial("archive.bin"), f"a GLACIER upload was answered {got!r}"
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="archive.bin"))
    assert missing[0] == "404", f"the refused upload left an object behind: {missing!r}"

    s3.put_object(Bucket=bucket, Key="archive.bin", Body=b"warm bytes", StorageClass="STANDARD_IA")
    head = s3.head_object(Bucket=bucket, Key="archive.bin")
    assert head.get("StorageClass") == "STANDARD_IA", (
        f"the STANDARD_IA neighbour was stored as {head.get('StorageClass')!r}")
    body = s3.get_object(Bucket=bucket, Key="archive.bin")["Body"].read()
    assert body == b"warm bytes", f"the allowed upload reads back as {body!r}"

    s3.put_object(Bucket=bucket, Key="plain.bin", Body=b"default class")
    plain = s3.head_object(Bucket=bucket, Key="plain.bin")
    assert "StorageClass" not in plain, (
        f"a write naming no class should be STANDARD, reported as {plain.get('StorageClass')!r}")

    got = _refusal(lambda: s3.copy_object(
        Bucket=bucket, Key="archive-copy.bin", StorageClass="GLACIER",
        CopySource={"Bucket": bucket, "Key": "archive.bin"}))
    assert got == denial("archive-copy.bin"), f"a copy into GLACIER was answered {got!r}"
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="archive-copy.bin"))
    assert missing[0] == "404", f"the refused copy left an object behind: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
