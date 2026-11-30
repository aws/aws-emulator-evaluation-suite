"""s3-csv-get-from-a-missing-bucket-rejected-no-such-bucket."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-from-a-missing-bucket-rejected-no-such-bucket"
GROUP = "csv-object-read-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A missing bucket's GetObject is 404 NoSuchBucket, with the exact message, even carrying a
    VersionId or Range that would otherwise draw their own rejection on a real bucket: the
    bucket-existence check runs before either is evaluated.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-nsb-")
    _seed(s3, bucket)
    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY))
    assert ctl == (200, _CSV), f"positive control: the seeded key must read; got {ctl!r}"

    ghost = ctx.unique_name("sim2real-csv-ghost-")
    got = _error(lambda: s3.get_object(Bucket=ghost, Key=_KEY))
    assert got == ("NoSuchBucket", 404, _NO_SUCH_BUCKET_MESSAGE), (
        f"a missing bucket must be 404 NoSuchBucket with the exact message; got {got!r}"
    )

    # A malformed VersionId alone draws 400 InvalidArgument, and a byte Range on an absent key
    # draws its own rejection, on a real bucket — but naming a missing bucket must still surface
    # as NoSuchBucket, because S3 resolves the bucket before either the version id or the range.
    got = _error(lambda: s3.get_object(
        Bucket=ghost, Key=_KEY, VersionId="not-a-real-version-id", Range="bytes=0-10"
    ))
    assert got == ("NoSuchBucket", 404, _NO_SUCH_BUCKET_MESSAGE), (
        f"a missing bucket must win over a malformed VersionId and a Range; got {got!r}"
    )


#: The object the carved-away BucketDeployment uploads, verbatim as the stack defines it
#: (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"
_NO_SUCH_BUCKET_MESSAGE = "The specified bucket does not exist"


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
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket;
    a failed delete raises so a leak is never reported as clean."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS,
    because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return exc.response["Error"]["Code"], status, exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
