"""s3-csv-presigned-sigv4-get-url-serves-the-sse-kms-csv."""

from __future__ import annotations

import sys
import urllib.error
import urllib.request

from botocore.config import Config
from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-presigned-sigv4-get-url-serves-the-sse-kms-csv"
GROUP = "csv-object-presigned"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SigV4 presigned GetObject URL fetched with a plain HTTP client returns 200, the SSE-KMS
    CSV body, Content-Type text/csv and the aws:kms encryption header.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-psu-")
    _seed(s3, bucket)
    # Path-style keeps the URL on the target's regional endpoint: the default virtual-host form
    # names the global host, which redirects for a fresh bucket outside us-east-1 and breaks the
    # signature on the follow.
    signer = ctx.client("s3", config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))
    url = signer.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": _KEY}, ExpiresIn=300)
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in url, f"the URL must be SigV4-presigned; got {url!r}"
    status, headers, body = _http_get(url)
    assert status == 200, f"the presigned URL must answer 200; got {status!r}: {body[:300]!r}"
    assert body == _CSV, f"the presigned body must be the stored CSV; got {body!r}"
    got = (headers.get("content-type"), headers.get("x-amz-server-side-encryption"))
    assert got == ("text/csv", "aws:kms"), f"the raw response must carry the object's headers; got {got!r}"


#: No trailing newline: 58 bytes, a header and three rows.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """Create a bucket (versioned, SSE-KMS default with the AWS managed key) and register teardown."""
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
    """PutObject the seeded CSV with Content-Type text/csv."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        try:
            s3.delete_bucket_policy(Bucket=bucket)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchBucket":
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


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
