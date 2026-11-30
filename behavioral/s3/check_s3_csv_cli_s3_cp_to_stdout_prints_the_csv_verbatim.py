"""s3-csv-cli-s3-cp-to-stdout-prints-the-csv-verbatim."""

from __future__ import annotations

import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools


CHECK = "s3-csv-cli-s3-cp-to-stdout-prints-the-csv-verbatim"
GROUP = "csv-object-cli"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`aws s3 cp s3://<bucket>/<key> -` streams exactly the stored bytes to stdout; the CLI
    issues HeadObject and a ranged GetObject itself, a different code path than a plain GetObject.
    The same command against a missing key exits non-zero naming the 404, with nothing on stdout.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-cli-")
    _seed(s3, bucket)
    env = ctx.subprocess_env()
    argv = ["aws", "s3", "cp", f"s3://{bucket}/{_KEY}", "-", "--region", ctx.region]
    p = subprocess.run(argv, capture_output=True, env=env, timeout=120, check=False)
    assert p.returncode == 0, f"aws s3 cp must succeed; rc {p.returncode}, stderr {p.stderr[-400:]!r}"
    assert p.stdout == _CSV, f"stdout must be the stored CSV exactly; got {p.stdout!r}"
    argv[3] = f"s3://{bucket}/missing.csv"
    p = subprocess.run(argv, capture_output=True, env=env, timeout=120, check=False)
    assert p.returncode != 0 and p.stdout == b"" and b"404" in p.stderr, (
        f"a missing key must fail with no output and a 404; rc {p.returncode}, stderr {p.stderr[-400:]!r}"
    )


#: The seeded object: no trailing newline, 58 bytes, a header and three rows.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str, *, kms: bool = True, versioned: bool = True) -> str:
    """A versioned, SSE-KMS (AWS managed key) bucket, public access blocked (the S3 default).
    The teardown is registered right after the create."""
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
    """PutObject the seeded CSV, Content-Type guessed from the `.csv` suffix."""
    return s3.put_object(Bucket=bucket, Key=key or _KEY, Body=_CSV if body is None else body,
                         ContentType="text/csv", **kwargs)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Drop the policy, abort uploads, delete every version and delete marker, then the bucket.

    A failed delete raises; only the resource's own not-found code is swallowed."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
            raise
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
