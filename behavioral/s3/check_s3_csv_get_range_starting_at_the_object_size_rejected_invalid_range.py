"""s3-csv-get-range-starting-at-the-object-size-rejected-invalid-range."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-range-starting-at-the-object-size-rejected-invalid-range"
GROUP = "csv-object-range"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Range starting at the object's size is 416 InvalidRange on both GetObject and HeadObject;
    one starting at the last byte is satisfiable on both. The boundary is exact: offset size-1 is
    satisfiable, offset size is not.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-ir-")
    _seed(s3, bucket)
    size = len(_CSV)

    resp = s3.get_object(Bucket=bucket, Key=_KEY, Range=f"bytes={size - 1}-")
    ctl = (*_read(resp), resp.get("ContentRange"))
    assert ctl == (206, _CSV[-1:], f"bytes {size - 1}-{size - 1}/{size}"), (
        f"positive control: the last byte must be satisfiable; got {ctl!r}"
    )
    code, status, message = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, Range=f"bytes={size}-"))
    assert (code, status, message) == ("InvalidRange", 416, "The requested range is not satisfiable"), (
        f"a GetObject range starting at the size must be 416 InvalidRange with S3's own message; "
        f"got {(code, status, message)!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=_KEY, Range=f"bytes={size - 1}-")
    assert head["ContentLength"] == 1, (
        f"HeadObject must agree the last byte is satisfiable and report ContentLength 1; got "
        f"{head['ContentLength']!r}"
    )
    head_code, head_status, _ = _error(
        lambda: s3.head_object(Bucket=bucket, Key=_KEY, Range=f"bytes={size}-")
    )
    assert (head_code, head_status) == ("416", 416), (
        f"HeadObject must agree a range starting at the size is unsatisfiable, reporting the bare "
        f"status 416 as its code since a HEAD refusal carries no body to parse; got "
        f"{(head_code, head_status)!r}"
    )


#: The CSV object the check uploads (no trailing newline: 58 bytes, a header and three rows).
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
    a failed delete raises, as only NoSuchBucket means it is already gone."""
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
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            if resp.get("Errors"):
                raise AssertionError(f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                                      f"{resp['Errors'][:3]!r}")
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
        meta = exc.response.get("ResponseMetadata", {})
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
