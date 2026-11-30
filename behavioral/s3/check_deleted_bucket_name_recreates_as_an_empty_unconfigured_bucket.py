"""deleted-bucket-name-recreates-as-an-empty-unconfigured-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-bucket-name-recreates-as-an-empty-unconfigured-bucket"
GROUP = "bucket-lifecycle"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "bucket-name-reuse"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _make_bucket(ctx, s3, name):
    """CreateBucket for ``name`` in the run Region, tagged in a follow-up call."""
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _purge_and_drop(s3, name):
    """Remove every version and delete marker of ``name``, then the bucket; absent means done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_gone(ctx, s3, name):
    """Poll HeadBucket until it answers 404 for ``name``."""
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) - 60.0))
    while True:
        try:
            s3.head_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "404":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("HeadBucket still finds the deleted bucket after the deadline")
        time.sleep(2)


def _recreate(ctx, s3, name):
    """CreateBucket for a just-deleted name, waiting out OperationAborted while the delete settles."""
    deadline = time.monotonic() + max(20.0, min(240.0, _time_left(ctx) - 60.0))
    pause = 2.0
    for _ in range(10):
        try:
            _make_bucket(ctx, s3, name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OperationAborted":
                raise
            if time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("CreateBucket kept answering OperationAborted for the deleted name")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a bucket frees its name: CreateBucket for the same name succeeds again, and the
    new bucket holds none of the old one's objects, versioning or tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/delete-bucket.html
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-reuse-")

    _make_bucket(ctx, s3, name)
    ctx.on_cleanup(lambda: _purge_and_drop(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=name, Key="ledger.txt", Body=b"first incarnation")

    first = s3.get_object(Bucket=name, Key="ledger.txt")["Body"].read()
    assert first == b"first incarnation", f"the first bucket served {first!r}"

    _purge_and_drop(s3, name)
    _until_gone(ctx, s3, name)

    _recreate(ctx, s3, name)
    tag_refusal = _refusal(lambda: s3.get_bucket_tagging(Bucket=name))
    assert tag_refusal == ("NoSuchTagSet", "The TagSet does not exist"), (
        f"the re-created bucket's tag read gave {tag_refusal!r}, not an absent tag set"
    )
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})

    versions = s3.list_object_versions(Bucket=name)
    left = [v["Key"] for v in versions.get("Versions", []) + versions.get("DeleteMarkers", [])]
    assert left == [], f"the re-created bucket lists versions from its predecessor: {left!r}"

    status = s3.get_bucket_versioning(Bucket=name).get("Status")
    assert status is None, f"the re-created bucket reports versioning {status!r}, not unversioned"

    code, message = _refusal(lambda: s3.get_object(Bucket=name, Key="ledger.txt"))
    assert (code, message) == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the predecessor's key gave {(code, message)!r}"
    )

    s3.put_object(Bucket=name, Key="ledger.txt", Body=b"second incarnation")
    second = s3.get_object(Bucket=name, Key="ledger.txt")
    assert second["Body"].read() == b"second incarnation", "the re-created bucket served other bytes"
    assert "VersionId" not in second, (
        f"a read from the unversioned re-created bucket carried a version id of length "
        f"{len(str(second.get('VersionId')))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
