"""recreated-bucket-name-carries-nothing-from-the-deleted-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-bucket-name-carries-nothing-from-the-deleted-bucket"
GROUP = "bucket-deletion-permanence"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"
_BODY = b"first generation of this bucket\n"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _purge(s3, bucket):
    """Delete every version and delete marker in ``bucket``, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _create(ctx, s3, bucket):
    """CreateBucket, waiting out OperationAborted while a just-deleted name is released."""
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() / 4))
    delay = 1.0
    for _ in range(10):
        try:
            s3.create_bucket(**params)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("CreateBucket still answered OperationAborted after 10 attempts")


def _await_bucket_gone(ctx, s3, bucket):
    """Poll HeadBucket until the deleted bucket answers 404; returns (code, HTTP status)."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() / 3))
    while True:
        try:
            s3.head_bucket(Bucket=bucket)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
        if time.monotonic() > deadline:
            raise AssertionError("HeadBucket still answers 200 for the deleted bucket")
        time.sleep(2)


def _version_entries(s3, bucket):
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    return [
        (e["Key"], e["VersionId"])
        for page in pages
        for e in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
    ]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A deleted bucket's objects, versions, tags and versioning are gone for good: the bucket is
    unreadable after DeleteBucket, and a new bucket under the same name starts empty and unconfigured.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-bucket.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-perm-")
    _create(ctx, s3, bucket)
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "generation", "Value": "one"}]})
    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY + b"amended\n")["VersionId"]

    read = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first)["Body"].read()
    assert read == _BODY, f"the first version read back {read!r}, expected {_BODY!r}"
    versions = sorted(v for _, v in _version_entries(s3, bucket))
    assert versions == sorted([first, second]), (
        f"the bucket lists {len(versions)} version(s), expected the 2 written"
    )
    written_tags = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    assert written_tags == [{"Key": "generation", "Value": "one"}], (
        f"the first bucket's tag set read back {written_tags!r}, expected generation=one"
    )
    enabled = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert enabled == "Enabled", (
        f"the first bucket reports versioning {enabled!r}, expected 'Enabled'"
    )

    _purge(s3, bucket)

    gone = _await_bucket_gone(ctx, s3, bucket)
    assert gone == ("404", 404), f"HeadBucket on the deleted bucket answered {gone!r}"

    _create(ctx, s3, bucket)

    entries = _version_entries(s3, bucket)
    assert entries == [], f"the re-created bucket lists {len(entries)} entry(ies) from before"
    old = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first))
    assert old == ("NoSuchVersion", "The specified version does not exist."), (
        f"reading a version of the deleted bucket answered {old!r}"
    )
    tagging = _refusal(lambda: s3.get_bucket_tagging(Bucket=bucket))
    assert tagging == ("NoSuchTagSet", "The TagSet does not exist"), (
        f"GetBucketTagging on the re-created bucket answered {tagging!r}"
    )
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status is None, f"the re-created bucket reports versioning {status!r}, expected none"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
