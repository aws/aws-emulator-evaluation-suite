"""s3-csv-get-with-a-foreign-expected-bucket-owner-denied."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-with-a-foreign-expected-bucket-owner-denied"
GROUP = "csv-object-read-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A version-pinned GetObject still enforces ExpectedBucketOwner on a superseded version.

    A foreign owner is 403 AccessDenied even when the call names an exact, no-longer-current
    VersionId, so the guard cannot be bypassed by pinning to history instead of reading live.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-ebo-")
    old_vid = _seed(s3, bucket)["VersionId"]
    _seed(s3, bucket, body=_CSV_V2)
    mine = ctx.account
    foreign = "111122223333"

    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY, VersionId=old_vid, ExpectedBucketOwner=mine))
    assert ctl == (200, _CSV), (
        f"positive control: the owner's own id must read the superseded version; got {ctl!r}"
    )
    code, status, message = _error(
        lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=old_vid, ExpectedBucketOwner=foreign)
    )
    assert (code, status, message) == ("AccessDenied", 403, _MISMATCH_MESSAGE), (
        f"a foreign ExpectedBucketOwner on a version-pinned read must be 403 AccessDenied "
        f"{_MISMATCH_MESSAGE!r}; got {(code, status, message)!r}"
    )


# ===== helpers =====
#: The CSV object a BucketDeployment would upload
#: (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
#: A second version of the same key, so the first version becomes history, not current.
_CSV_V2 = b"Name,Age,City\nJohn,26,New York\nJane,31,London\nBob,36,Paris"
_KEY = "sample.csv"
_MISMATCH_MESSAGE = "Access Denied"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """The bucket's shape: versioned, SSE-KMS with the AWS managed key, public access
    blocked (the S3 default). The teardown is registered right after the create."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if kms:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
        )
    return bucket


def _seed(s3, bucket: str, key: str = None, body: bytes = None, **kwargs) -> dict:
    """PutObject the seeded CSV as BucketDeployment does (Content-Type guessed from .csv)."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Abort uploads, delete every version and delete marker, then the bucket. A failed delete
    raises; only the bucket already being gone is swallowed."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call
    SUCCEEDS, because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        err = exc.response["Error"]
        return err["Code"], meta.get("HTTPStatusCode"), err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
