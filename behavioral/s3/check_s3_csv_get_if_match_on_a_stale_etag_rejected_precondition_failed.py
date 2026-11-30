"""s3-csv-get-if-match-on-a-stale-etag-rejected-precondition-failed."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-if-match-on-a-stale-etag-rejected-precondition-failed"
GROUP = "csv-object-conditional"
SERVICES = ["s3"]


#: The exact 412 AWS returns for a GetObject precondition failure.
_PRECONDITION = ("PreconditionFailed", 412, "At least one of the pre-conditions you specified did not hold")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """If-Match is evaluated before Range: a stale ETag is refused with a bare 412, never a 206
    slice of the body, while the current ETag's Range answer still serves the requested slice.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-im-")
    old = _seed(s3, bucket)["ETag"]
    newer = _CSV + b"\nAmy,40,Rome"
    new = _seed(s3, bucket, body=newer)["ETag"]
    assert old != new, f"the overwrite must change the ETag; both {old!r}"

    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY, IfMatch=new))
    assert ctl == (200, newer), f"positive control: If-Match on the current ETag must read; got {ctl!r}"

    err = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, IfMatch=old))
    assert err == _PRECONDITION, f"If-Match on a stale ETag must be {_PRECONDITION!r}; got {err!r}"

    err = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, IfMatch=old, Range="bytes=0-4"))
    assert err == _PRECONDITION, (
        f"a Range header must not bypass a stale If-Match; expected {_PRECONDITION!r}, got {err!r}"
    )

    sliced = s3.get_object(Bucket=bucket, Key=_KEY, IfMatch=new, Range="bytes=0-4")
    got = (sliced["ResponseMetadata"]["HTTPStatusCode"], sliced["Body"].read(), sliced.get("ContentRange"))
    want = (206, newer[:5], f"bytes 0-4/{len(newer)}")
    assert got == want, f"Range with the current ETag must still answer a 206 slice; got {got!r}"


#: The object the carved-away BucketDeployment uploads, byte-for-byte
#: (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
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
    a failed delete raises, since only NoSuchBucket means the bucket is actually gone."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
            raise
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: {resp['Errors'][:3]!r}"
                )
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS,
    because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], status, err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
