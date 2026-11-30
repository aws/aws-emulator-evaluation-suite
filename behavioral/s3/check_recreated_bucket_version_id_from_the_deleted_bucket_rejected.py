"""recreated-bucket-version-id-from-the-deleted-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-bucket-version-id-from-the-deleted-bucket-rejected"
GROUP = "bucket-lifecycle"
SERVICES = ["s3"]

_KEY = "report.csv"


def _create(ctx, s3, name):
    """CreateBucket for ``name`` in the run Region, then tag it."""
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "version-after-reuse"}]}
    )


def _empty_then_delete(s3, name):
    """Delete every version and marker in ``name`` and then the bucket; a missing bucket is done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            batch = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if batch:
                s3.delete_objects(Bucket=name, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error_of(fn):
    """``(code, message)`` the call is refused with; an accepted call raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted, returning {got!r}")


def _wait_absent(ctx, s3, name):
    """Poll HeadBucket until the deleted bucket answers 404."""
    deadline = time.monotonic() + max(15.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        try:
            s3.head_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "404":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("HeadBucket kept finding the deleted bucket")
        time.sleep(2)


def _create_again(ctx, s3, name):
    """Re-create a just-deleted name, backing off while S3 answers OperationAborted."""
    deadline = time.monotonic() + max(20.0, min(240.0, ctx.time_left() - 60.0))
    pause = 2.0
    for _ in range(10):
        try:
            _create(ctx, s3, name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted":
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("CreateBucket answered OperationAborted on every attempt")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A version id minted in a deleted bucket names nothing in a bucket re-created under its name:
    GetObject with it is refused NoSuchVersion, while the new bucket's own version id reads back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/RetrievingObjectVersions.html
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-verreuse-")

    _create(ctx, s3, name)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, name))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    old_vid = s3.put_object(Bucket=name, Key=_KEY, Body=b"old,rows\n")["VersionId"]
    old = s3.get_object(Bucket=name, Key=_KEY, VersionId=old_vid)["Body"].read()
    assert old == b"old,rows\n", f"the first bucket served {old!r} for its own version"

    _empty_then_delete(s3, name)
    _wait_absent(ctx, s3, name)
    _create_again(ctx, s3, name)
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    new_vid = s3.put_object(Bucket=name, Key=_KEY, Body=b"new,rows\n")["VersionId"]
    assert new_vid != old_vid, "the re-created bucket minted the deleted bucket's version id again"

    control = s3.get_object(Bucket=name, Key=_KEY, VersionId=new_vid)["Body"].read()
    assert control == b"new,rows\n", f"the new bucket's own version served {control!r}"

    got = _error_of(lambda: s3.get_object(Bucket=name, Key=_KEY, VersionId=old_vid))
    assert got == ("NoSuchVersion", "The specified version does not exist."), (
        f"GetObject with the deleted bucket's version id gave {got!r}"
    )

    pages = s3.get_paginator("list_object_versions").paginate(Bucket=name, Prefix=_KEY)
    listed = [v["VersionId"] for p in pages for v in p.get("Versions", [])]
    assert listed == [new_vid], (
        f"the re-created bucket lists {len(listed)} version(s); expected only its own write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
