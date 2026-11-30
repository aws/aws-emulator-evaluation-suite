"""s3-csv-get-with-part-number-and-range-together-rejected-invalid-request."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-with-part-number-and-range-together-rejected-invalid-request"
GROUP = "csv-object-parts"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject naming both PartNumber and Range is 400 InvalidRequest with an exact message;
    HeadObject rejects the identical combination but its bodyless response surfaces the bare
    status string as the code instead, so a HEAD-only client must branch on HTTP status.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-pnr-")
    _seed(s3, bucket)
    alone = (_read(s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=1))[0],
             _read(s3.get_object(Bucket=bucket, Key=_KEY, Range="bytes=0-3"))[0])
    assert alone == (206, 206), f"positive control: each selector alone must read 206; got {alone!r}"
    code, status, message = _error(
        lambda: s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=1, Range="bytes=0-3")
    )
    assert (code, status, message) == (
        "InvalidRequest", 400, "Cannot specify both Range header and partNumber query parameter",
    ), f"PartNumber with Range on GetObject must be 400 InvalidRequest with that exact message; got {(code, status, message)!r}"

    head_alone = s3.head_object(Bucket=bucket, Key=_KEY, PartNumber=1)["ContentLength"]
    assert head_alone == len(_CSV), f"positive control: HEAD part 1 alone must report the full length; got {head_alone!r}"
    head_code, head_status, _ = _error(
        lambda: s3.head_object(Bucket=bucket, Key=_KEY, PartNumber=1, Range="bytes=0-3")
    )
    assert head_status == 400, f"PartNumber with Range on HeadObject must also answer 400; got {head_status!r}"
    assert head_code == "400", (
        f"HEAD carries no XML error body, so botocore has no InvalidRequest code to recover and "
        f"falls back to the bare status string GetObject's semantic code replaces; got {head_code!r}"
    )


#: The CSV object the check seeds, byte for byte as a BucketDeployment uploads it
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
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket.

    NoSuchBucket means a check already deleted it; any other failure raises so a leak is
    recorded rather than swallowed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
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
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode"), exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
