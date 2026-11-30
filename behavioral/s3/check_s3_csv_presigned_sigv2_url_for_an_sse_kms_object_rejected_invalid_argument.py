"""s3-csv-presigned-sigv2-url-for-an-sse-kms-object-rejected-invalid-argument."""

from __future__ import annotations

import re
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError
from behavioral_harness import tags


CHECK = "s3-csv-presigned-sigv2-url-for-an-sse-kms-object-rejected-invalid-argument"
GROUP = "csv-object-presigned"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SigV2 presigned URL for an SSE-KMS object is 400 InvalidArgument; the same URL form
    reads an SSE-S3 object. S3 refuses any request touching an SSE-KMS object unless it is
    SigV4-signed, and the SSE-S3 control pins the refusal to the encryption, not the signature.
    """
    s3 = ctx.client("s3")
    kms = _estate_bucket(ctx, s3, "sim2real-csv-p2k-")
    plain = _estate_bucket(ctx, s3, "sim2real-csv-p2s-", kms=False, versioned=False)
    _seed(s3, kms)
    _seed(s3, plain)
    legacy = ctx.client("s3", config=Config(signature_version="s3", s3={"addressing_style": "path"}))
    ctl_url = legacy.generate_presigned_url("get_object", Params={"Bucket": plain, "Key": _KEY}, ExpiresIn=300)
    assert "Signature=" in ctl_url and "X-Amz-Algorithm" not in ctl_url, (
        f"the URL must be SigV2-presigned; got {ctl_url!r}"
    )
    status, _, body = _http_get(ctl_url)
    assert (status, body) == (200, _CSV), (
        f"positive control: a SigV2 URL must read an SSE-S3 object; got {status!r} {body[:300]!r}"
    )
    url = legacy.generate_presigned_url("get_object", Params={"Bucket": kms, "Key": _KEY}, ExpiresIn=300)
    status, _, body = _http_get(url)
    code = re.search(rb"<Code>([^<]+)</Code>", body)
    arg = re.search(rb"<ArgumentName>([^<]+)</ArgumentName>", body)
    got = (status, code.group(1).decode() if code else None, arg.group(1).decode() if arg else None)
    assert got == (400, "InvalidArgument", "Authorization"), (
        f"a SigV2 URL for an SSE-KMS object must be 400 InvalidArgument on Authorization; got {got!r} "
        f"{body[:300]!r}"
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
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket.

    A failed delete raises; only the resource's own not-found code means it is already gone.
    """
    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            try:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
                    raise
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            errors = resp.get("Errors") or []
            assert not errors, f"delete_objects on {bucket} reported errors: {errors!r}"
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _http_get(url: str) -> tuple:
    """(status, lower-cased headers, body) of a plain GET on a presigned URL; an HTTP error
    status is returned, not raised."""
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310 - presigned URL
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
