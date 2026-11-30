"""s3-csv-get-and-head-with-a-malformed-version-id-rejected."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-and-head-with-a-malformed-version-id-rejected"
GROUP = "csv-object-read-rejected"
SERVICES = ["s3"]

_BAD_VID = "not-a-real-version-id"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A VersionId S3 never minted is 400 on GetObject, HeadObject and GetObjectAttributes, not
    NoSuchVersion. GetObject and GetObjectAttributes carry a body, so their errors carry a
    modelled code and message; HEAD has none, so botocore surfaces only the bare status/reason.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-vid-")
    vid = _seed(s3, bucket)["VersionId"]

    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY, VersionId=vid))
    assert ctl == (200, _CSV), f"positive control: the real VersionId must read; got {ctl!r}"
    head_len = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=vid)["ContentLength"]
    assert head_len == len(_CSV), (
        f"positive control: HEAD by the real VersionId must report ContentLength {len(_CSV)}; got {head_len!r}"
    )
    attrs_len = s3.get_object_attributes(
        Bucket=bucket, Key=_KEY, VersionId=vid, ObjectAttributes=["ObjectSize"],
    )["ObjectSize"]
    assert attrs_len == len(_CSV), (
        f"positive control: GetObjectAttributes by the real VersionId must report ObjectSize "
        f"{len(_CSV)}; got {attrs_len!r}"
    )

    code, status, message = _error(lambda: s3.get_object(Bucket=bucket, Key=_KEY, VersionId=_BAD_VID))
    assert (code, status, message) == ("InvalidArgument", 400, "Invalid version id specified"), (
        f"a malformed VersionId must be 400 InvalidArgument 'Invalid version id specified'; "
        f"got {(code, status, message)!r}"
    )
    head_code, head_status, head_message = _error(lambda: s3.head_object(Bucket=bucket, Key=_KEY, VersionId=_BAD_VID))
    assert (head_code, head_status, head_message) == ("400", 400, "Bad Request"), (
        f"HeadObject must also refuse the malformed VersionId with 400, but since HEAD carries no "
        f"body botocore surfaces only the bare status/reason, not InvalidArgument; "
        f"got {(head_code, head_status, head_message)!r}"
    )
    attrs_code, attrs_status, attrs_message = _error(lambda: s3.get_object_attributes(
        Bucket=bucket, Key=_KEY, VersionId=_BAD_VID, ObjectAttributes=["ObjectSize"],
    ))
    assert (attrs_code, attrs_status, attrs_message) == ("InvalidArgument", 400, "Invalid version id specified"), (
        f"GetObjectAttributes carries a body like GetObject, so it must refuse the same malformed "
        f"VersionId the same way, not the bare-status HEAD form; got "
        f"{(attrs_code, attrs_status, attrs_message)!r}"
    )


#: A CSV object body (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """A versioned, SSE-KMS bucket with the AWS managed key, public access blocked (the S3
    default). The teardown is registered right after the create."""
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
    """PutObject the seeded CSV with its Content-Type set explicitly."""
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
