"""s3-csv-get-of-a-missing-key-rejected-no-such-key."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-get-of-a-missing-key-rejected-no-such-key"
GROUP = "csv-object-read-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject on a key the bucket never held is 404 NoSuchKey; naming a VersionId real only
    for a DIFFERENT key turns that into 404 NoSuchVersion, so the version lookup — not whether
    the key itself ever existed — decides the error. HeadObject on the missing key is a bare 404.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-nsk-")
    _seed(s3, bucket)
    foreign_vid = _seed(s3, bucket, key="other.csv")["VersionId"]
    ctl = _read(s3.get_object(Bucket=bucket, Key=_KEY))
    assert ctl == (200, _CSV), f"positive control: the seeded key must read; got {ctl!r}"

    code, status, message, _ = _error(lambda: s3.get_object(Bucket=bucket, Key="missing.csv"))
    assert (code, status) == ("NoSuchKey", 404), f"a missing key must be 404 NoSuchKey; got {code!r}/{status!r}"
    assert message == _NO_SUCH_KEY_MSG, f"NoSuchKey must carry {_NO_SUCH_KEY_MSG!r}; got {message!r}"

    code, status, message, _ = _error(
        lambda: s3.get_object(Bucket=bucket, Key="missing.csv", VersionId=foreign_vid)
    )
    assert (code, status) == ("NoSuchVersion", 404), (
        f"a missing key read by a VersionId real for a different key must be 404 NoSuchVersion, "
        f"not NoSuchKey; got {code!r}/{status!r}"
    )
    assert message == _NO_SUCH_VERSION_MSG, f"NoSuchVersion must carry {_NO_SUCH_VERSION_MSG!r}; got {message!r}"

    code, status, message, _ = _error(lambda: s3.head_object(Bucket=bucket, Key="missing.csv"))
    assert (code, status) == ("404", 404), f"HeadObject on a missing key must be a bare 404; got {code!r}/{status!r}"
    assert message == _HEAD_404_MSG, f"a bodiless HeadObject 404 must carry {_HEAD_404_MSG!r}; got {message!r}"


#: The object the carved-away BucketDeployment uploads, byte for byte
#: (no trailing newline: 58 bytes, a header and three rows).
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"
_NO_SUCH_KEY_MSG = "The specified key does not exist."
_NO_SUCH_VERSION_MSG = "The specified version does not exist."
_HEAD_404_MSG = "Not Found"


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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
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
    raises on any failure but the bucket already being gone."""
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
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple:
    """(AWS error code, HTTP status, message, lower-cased response headers) fn() raises; raises
    itself when the call SUCCEEDS, because real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        hdrs = {k.lower(): v for k, v in (meta.get("HTTPHeaders") or {}).items()}
        return (
            exc.response["Error"]["Code"],
            meta.get("HTTPStatusCode"),
            exc.response["Error"].get("Message", ""),
            hdrs,
        )
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
