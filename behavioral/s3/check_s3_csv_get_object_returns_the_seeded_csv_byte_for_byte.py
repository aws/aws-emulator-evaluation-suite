"""s3-csv-get-object-returns-the-seeded-csv-byte-for-byte."""

from __future__ import annotations

import csv
import io

from behavioral_harness import tags
from botocore.exceptions import ClientError


CHECK = "s3-csv-get-object-returns-the-seeded-csv-byte-for-byte"
GROUP = "csv-object-read"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject on the seeded CSV returns its 58 bytes exactly, and they parse to the header and
    three rows, with the stored Content-Type and the bucket's SSE-KMS marker carried on the read.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-get-")
    _seed(s3, bucket)
    resp = s3.get_object(Bucket=bucket, Key=_KEY)
    status, body = _read(resp)
    assert status == 200, f"a plain GetObject must answer 200; got {status!r}"
    assert resp["ContentLength"] == len(_CSV) == 58, (
        f"ContentLength must be the 58 bytes stored; got {resp['ContentLength']!r}"
    )
    assert body == _CSV, f"the body must be the seeded bytes exactly; got {body!r}"
    rows = list(csv.reader(io.StringIO(body.decode("utf-8"))))
    assert rows[0] == ["Name", "Age", "City"], f"the first row must be the header; got {rows[:1]!r}"
    assert [r[0] for r in rows[1:]] == ["John", "Jane", "Bob"], (
        f"three data rows in seeded order must follow the header; got {rows[1:]!r}"
    )
    assert {r[0]: int(r[1]) for r in rows[1:]} == {"John": 25, "Jane": 30, "Bob": 35}, (
        f"each row must keep its Age column; got {rows[1:]!r}"
    )
    assert (resp.get("ContentType"), resp.get("ServerSideEncryption")) == ("text/csv", "aws:kms"), (
        f"the read must carry the stored Content-Type and the bucket's SSE-KMS default; got "
        f"{resp.get('ContentType')!r}, {resp.get('ServerSideEncryption')!r}"
    )


#: The exact bytes of the object the carved-away BucketDeployment uploads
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
