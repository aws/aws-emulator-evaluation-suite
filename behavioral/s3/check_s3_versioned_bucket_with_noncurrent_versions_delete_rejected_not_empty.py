"""s3-versioned-bucket-with-noncurrent-versions-delete-rejected-not-empty."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "s3-versioned-bucket-with-noncurrent-versions-delete-rejected-not-empty"
GROUP = "bucket-compare-rejected"
SERVICES = ["s3"]

_BODY = b"Hello world!!."
_DIR1 = "mydocuments/"
_DIR2 = "yourdocuments/"
_LEAF = "sample.txt"

#: AWS's own exact (code, message) for each refusal this check exercises.
_BUCKET_NOT_EMPTY = (
    "BucketNotEmpty",
    "The bucket you tried to delete is not empty. You must delete all versions in the bucket.",
)
_NO_SUCH_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")

_MANAGED_TAGS = {"sim2real:managed": "true", "sim2real:check": CHECK}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A versioned bucket refuses DeleteBucket with BucketNotEmpty while any noncurrent version or
    delete marker remains, even though the current listing is empty; purging only one of two keys'
    remnants still leaves it refused, and purging every version and marker then lets it succeed."""
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, "sim2real-scn-nonempty-")
    key1, key2 = _DIR1 + _LEAF, _DIR2 + _LEAF
    s3.put_object(Bucket=bucket, Key=key1, Body=_BODY)
    s3.put_object(Bucket=bucket, Key=key2, Body=_BODY)
    for key in (key1, key2):
        marker = s3.delete_object(Bucket=bucket, Key=key)
        assert marker.get("DeleteMarker") is True, (
            f"deleting {key!r} without a version id in a versioned bucket must create a delete "
            f"marker; got {marker!r}"
        )
    assert _list_all(s3, bucket) == [], "the current listing must be empty after both deletes"

    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == _BUCKET_NOT_EMPTY, (
        f"both keys' noncurrent version and delete marker remain, so DeleteBucket must fail with "
        f"AWS's exact BucketNotEmpty message; got {got!r}"
    )

    all_left = _versions_and_markers(s3, bucket)
    left1 = [(k, v) for k, v in all_left if k == key1]
    left2 = [(k, v) for k, v in all_left if k == key2]
    assert len(left1) == 2 and len(left2) == 2, (
        f"each key must leave one version and one delete marker; got {all_left!r}"
    )

    s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k, "VersionId": v} for k, v in left1]})
    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == _BUCKET_NOT_EMPTY, (
        f"purging only {key1!r}'s remnants leaves {key2!r}'s version and delete marker behind, so "
        f"DeleteBucket must still fail with AWS's exact BucketNotEmpty message; got {got!r}"
    )
    still_left = _versions_and_markers(s3, bucket)
    assert set(still_left) == set(left2), (
        f"only {key2!r}'s version and delete marker should remain; got {still_left!r}"
    )

    s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k, "VersionId": v} for k, v in left2]})
    gone = s3.delete_bucket(Bucket=bucket)
    status = gone["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, (
        f"positive control: DeleteBucket on the fully emptied bucket answered HTTP {status!r}"
    )

    got = _error(lambda: s3.list_object_versions(Bucket=bucket))
    assert got == _NO_SUCH_BUCKET, (
        f"after the bucket is deleted, ListObjectVersions must fail with AWS's exact NoSuchBucket "
        f"message; got {got!r}"
    )


def _make_bucket(ctx, prefix: str) -> str:
    """A hardened, versioned bucket under ctx.unique_name, tagged and cleanup registered at once."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _MANAGED_TAGS.items()]},
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return bucket


def _list_all(s3, bucket: str) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated: page one is not the answer."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(page.get("Contents") or [])
    return out


def _versions_and_markers(s3, bucket: str) -> list[tuple[str, str]]:
    """Every (Key, VersionId) of a version or a delete marker, paginated."""
    out: list[tuple[str, str]] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend(
            (v["Key"], v["VersionId"])
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        )
    return out


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
