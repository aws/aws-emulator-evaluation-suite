"""mbes-delete-bucket-with-only-noncurrent-history-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-delete-bucket-with-only-noncurrent-history-rejected"
GROUP = "versioned-delete"
SERVICES = ["s3"]

_FILE1 = b"sample content 1"
_FILE2 = b"sample content 2"

#: The exact messages real AWS returns with these codes.
_BUCKET_NOT_EMPTY_MSG = (
    "The bucket you tried to delete is not empty. You must delete all versions in the bucket."
)
_NO_SUCH_BUCKET_MSG = "The specified bucket does not exist"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket with no current keys but surviving version history refuses DeleteBucket until that
    history is purged by version id; a bucket holding only a pending, never-completed multipart
    upload does not, because an incomplete upload is never an object and never counts as history.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucket.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, "backup")
    service = bucket.split("-service-", 1)[0]
    key = f"{service}-file1.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_FILE1)
    s3.delete_object(Bucket=bucket, Key=key)
    assert s3.list_objects_v2(Bucket=bucket).get("KeyCount") == 0, "the key listing must be empty"

    code, status, message = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert (code, status, message) == ("BucketNotEmpty", 409, _BUCKET_NOT_EMPTY_MSG), (
        f"a bucket holding only noncurrent history must refuse deletion with "
        f"('BucketNotEmpty', 409, {_BUCKET_NOT_EMPTY_MSG!r}); got {(code, status, message)!r}"
    )
    left = _entries(ctx, bucket)
    assert sorted(e[0] for e in left) == ["marker", "version"], (
        f"the rejected delete must leave the version and its marker in place; got {left!r}"
    )

    # Positive control: the same call succeeds once the history is purged by version id.
    assert _purge(ctx, bucket) == 2, "the purge must remove the one version and the one marker"
    s3.delete_bucket(Bucket=bucket)
    code, status, message = _error(lambda: s3.list_object_versions(Bucket=bucket))
    assert (code, status, message) == ("NoSuchBucket", 404, _NO_SUCH_BUCKET_MSG), (
        f"the purged bucket must have been deleted; listing it answered {(code, status, message)!r}"
    )

    # A different kind of "not current" state: a multipart upload that was started but never
    # completed or aborted. It holds no key, no version and no marker, so it must not be graded
    # like the history above.
    bucket2 = _bucket(ctx, "pending-upload", versioned=False)
    key2 = f"{service}-file2.txt"
    upload_id = s3.create_multipart_upload(Bucket=bucket2, Key=key2)["UploadId"]
    pending = s3.list_multipart_uploads(Bucket=bucket2).get("Uploads") or []
    assert [u["UploadId"] for u in pending] == [upload_id], (
        f"the fresh bucket must show exactly the one pending upload; got {pending!r}"
    )
    s3.delete_bucket(Bucket=bucket2)
    code, status, message = _error(lambda: s3.list_multipart_uploads(Bucket=bucket2))
    assert (code, status, message) == ("NoSuchBucket", 404, _NO_SUCH_BUCKET_MSG), (
        f"a pending multipart upload must not block DeleteBucket; the deleted bucket answered "
        f"{(code, status, message)!r} instead of ('NoSuchBucket', 404, {_NO_SUCH_BUCKET_MSG!r})"
    )


def _bucket(ctx, label: str, *, versioned: bool = True) -> str:
    """A service bucket: SSE-S3, public access blocked, versioned
    when asked.

    The purge-and-delete net is registered straight after the create, before any configuration call
    can fail and strand the bucket.
    """
    s3 = ctx.client("s3")
    name = ctx.unique_name(f"sim2real-mbes-{label}-service-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, name))
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _entries(ctx, bucket: str, **kwargs) -> list[tuple]:
    """Every version then every delete marker, as (kind, key, version_id, is_latest).

    Each list keeps the order S3 returned it in (key ascending, newest first). The two lists are
    NOT merged: LastModified has one-second resolution, so a merge by time is not well defined.
    """
    out: list[tuple] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket, **kwargs):
        out += [("version", v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        out += [("marker", d["Key"], d["VersionId"], d["IsLatest"]) for d in page.get("DeleteMarkers") or []]
    return out


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker, 1000 per call; return how many were deleted."""
    s3 = ctx.client("s3")
    n = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        for i in range(0, len(objs), 1000):
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs[i:i + 1000], "Quiet": True})
        n += len(objs)
    return n


def _drop_bucket(ctx, bucket: str) -> None:
    """The cleanup: abort every pending upload, purge every version, then delete the bucket.

    A bucket already gone is fine either way the multipart-upload DeleteBucket question resolves.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for u in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        _purge(ctx, bucket)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, int, str]:
    """(error code, HTTP status, message) of a call that must FAIL; a success is a mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        resp = exc.response
        return (
            resp["Error"]["Code"],
            resp["ResponseMetadata"]["HTTPStatusCode"],
            resp["Error"].get("Message", ""),
        )
    raise AssertionError("expected the call to be rejected, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
