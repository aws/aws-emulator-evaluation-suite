"""s3-csv-get-part-number-past-a-single-part-object-rejected-invalid-part-number."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-part-number-past-a-single-part-object-rejected-invalid-part-number"
GROUP = "csv-object-parts"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject PartNumber=2 on a single-part object is 416 InvalidPartNumber with that exact
    message; HeadObject carries no error body, so the identical rejection surfaces only as a bare
    416. PartNumber=1 on either verb serves the whole object, never a PartsCount.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-pn-")
    _seed(s3, bucket)

    got1 = s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=1)
    ctl = (*_read(got1), got1.get("ContentRange"), got1.get("PartsCount"))
    assert ctl == (206, _CSV, f"bytes 0-{len(_CSV) - 1}/{len(_CSV)}", None), (
        f"positive control: part 1 of a single-part object is the whole object as 206 with no "
        f"PartsCount; got {ctl!r}"
    )
    head1 = s3.head_object(Bucket=bucket, Key=_KEY, PartNumber=1)
    assert (head1["ContentLength"], head1.get("PartsCount")) == (len(_CSV), None), (
        f"HEAD PartNumber=1 on a single-part object must report the whole length {len(_CSV)} and "
        f"no PartsCount; got {head1['ContentLength']!r}/{head1.get('PartsCount')!r}"
    )

    code, status, message = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=2))
    assert (code, status) == ("InvalidPartNumber", 416), (
        f"GetObject part 2 of a single-part object must be 416 InvalidPartNumber; got "
        f"{code!r}/{status!r}"
    )
    assert message == "The requested partnumber is not satisfiable", (
        f"GetObject InvalidPartNumber message mismatch: {message!r}"
    )

    # HeadObject never carries a response body, so the same server-side rejection cannot surface
    # S3's own code or message: botocore falls back to the bare HTTP status and its generic
    # reason phrase instead of "InvalidPartNumber" / "The requested partnumber is not satisfiable".
    head = _error(lambda: s3.head_object(Bucket=bucket, Key=_KEY, PartNumber=2))
    assert head == ("416", 416, "Range Not Satisfiable"), (
        f"HeadObject part 2 of a single-part object is bodyless, so botocore reports the generic "
        f"HTTP reason instead of S3's own error; expected ('416', 416, 'Range Not Satisfiable'), "
        f"got {head!r}"
    )

    # Effect absent: the rejected PartNumber=2 reads left part 1 readable at the same bytes.
    again = _read(s3.get_object(Bucket=bucket, Key=_KEY, PartNumber=1))
    assert again == (206, _CSV), (
        f"part 1 must still read correctly after the rejected PartNumber=2 calls; got {again!r}"
    )


#: The CSV object the check seeds and reads back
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

    Only the resource's own not-found code means it is already gone; every other failure raises.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")

    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise

    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise

    try:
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
    """(AWS error code, HTTP status, message) fn() raises; raises itself when the call SUCCEEDS,
    because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), status, err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
