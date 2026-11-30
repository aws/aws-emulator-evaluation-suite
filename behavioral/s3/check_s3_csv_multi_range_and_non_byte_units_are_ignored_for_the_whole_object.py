"""s3-csv-multi-range-and-non-byte-units-are-ignored-for-the-whole-object."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-csv-multi-range-and-non-byte-units-are-ignored-for-the-whole-object"
GROUP = "csv-object-range"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multi-range or a non-bytes-unit Range is ignored, not rejected, by GetObject and HeadObject:
    each answers 200 for the whole object with no Content-Range, since S3 supports only one
    byte range per request.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-mr-")
    _seed(s3, bucket)
    got = {}
    for rng in ("bytes=0-3,5-8", "lines=1-2"):
        resp = s3.get_object(Bucket=bucket, Key=_KEY, Range=rng)
        status, body = _read(resp)
        got[rng] = (status, resp.get("ContentRange"), body)
    want = {rng: (200, None, _CSV) for rng in got}
    assert got == want, f"an unsupported Range must be ignored; want {want!r}, got {got!r}"

    got_head = {}
    for rng in ("bytes=0-3,5-8", "lines=1-2"):
        resp = s3.head_object(Bucket=bucket, Key=_KEY, Range=rng)
        got_head[rng] = (resp["ResponseMetadata"]["HTTPStatusCode"], resp.get("ContentRange"),
                         resp["ContentLength"])
    want_head = {rng: (200, None, len(_CSV)) for rng in got_head}
    assert got_head == want_head, (
        f"a HEAD with an unsupported Range must report the whole object, no ContentRange; "
        f"want {want_head!r}, got {got_head!r}"
    )


#: The object the carved-away BucketDeployment uploads, byte for byte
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
    """Delete every object version and delete marker, then the bucket; only NoSuchBucket means
    it is already gone, every other failure raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _read(resp: dict) -> tuple:
    """(HTTP status, body bytes) of a GetObject response."""
    return resp["ResponseMetadata"]["HTTPStatusCode"], resp["Body"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
