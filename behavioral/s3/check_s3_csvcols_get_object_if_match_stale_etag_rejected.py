"""s3-csvcols-get-object-if-match-stale-etag-rejected."""

from __future__ import annotations

import hashlib

from behavioral_harness import tags

CHECK = "s3-csvcols-get-object-if-match-stale-etag-rejected"
GROUP = "conditional-download"
SERVICES = ["s3"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetObject's If-Match compares the literal stored ETag, including a multipart upload's
    composite part-count token, and rejects a pre-overwrite ETag once the key is replaced.
    """
    s3, bucket, first = _carve_estate(ctx)
    body, _ = _get_bytes(s3, bucket, _SEED_KEY, IfMatch=first["ETag"])
    assert body == _SEED_BYTES, f"positive control: If-Match on the current ETag serves the object; got {body[:80]!r}"

    second_etag = _overwrite_multipart(ctx, s3, bucket)
    assert "-" in second_etag, f"a multipart completion's ETag must carry the part-count suffix; got {second_etag!r}"
    assert second_etag != first["ETag"], f"the overwrite must change the ETag; both {first['ETag']!r}"

    body, _ = _get_bytes(s3, bucket, _SEED_KEY, IfMatch=second_etag)
    assert body == _MPU_BYTES, (
        f"If-Match on the multipart upload's own composite ETag {second_etag!r} must serve the "
        f"object by comparing the literal token, not a recomputed hash; got {len(body)} bytes"
    )

    code = _error_code(lambda: s3.get_object(Bucket=bucket, Key=_SEED_KEY, IfMatch=first["ETag"]))
    assert code == "PreconditionFailed", f"If-Match on a superseded ETag must be PreconditionFailed; got {code!r}"


#: The seeded object, byte for byte: eight spaces of indentation on every data row and no trailing
#: newline, so a target that normalises whitespace or appends one changes what is downloaded.
_SEED_KEY = "products.csv"
_SEED = (
    "product_id,name,category,price,stock,description\n"
    "        PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
    "        PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
    "        PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
    "        PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
    "        PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"
)
_SEED_BYTES = _SEED.encode()

_MIB = 1024 * 1024


def _pattern(tag: str, size: int) -> bytes:
    """Deterministic, non-trivial bytes of exactly `size`, seeded by `tag` (no RNG, no clock)."""
    unit = hashlib.sha256(tag.encode()).digest()
    return (unit * (size // len(unit) + 1))[:size]


#: The overwrite's two parts: the first at the 5 MiB minimum multipart part size, so completion
#: mints a composite ETag ("<hex>-2") rather than a plain MD5.
_MPU_PART1 = _pattern("csvcols-mpu-part1", 5 * _MIB)
_MPU_PART2 = _pattern("csvcols-mpu-part2", 111_111)
_MPU_BYTES = _MPU_PART1 + _MPU_PART2


def _carve_estate(ctx, *, seed: bool = True):
    """One hardened bucket (versioned, SSE-S3, block-all, SSL-enforced) holding the seeded CSV.

    Returns (client, bucket, the PutObject response or None).
    """
    import json

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-csvcols-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region whose CreateBucket REJECTS a
    # LocationConstraint; the check itself runs in whatever region the target is.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_ssl_policy(bucket)))
    put = None
    if seed:
        put = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BYTES, ContentType="text/csv")
    return s3, bucket, put


def _ssl_policy(bucket: str) -> dict:
    """The statement CDK's `enforceSSL: true` synthesises: deny every action over plain HTTP."""
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": "*"},
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }],
    }


def _overwrite_multipart(ctx, s3, bucket: str) -> str:
    """Replace the seeded key with a two-part multipart upload; returns its composite ETag."""
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_SEED_KEY)["UploadId"]
    ctx.on_cleanup(lambda: _abort_upload(s3, bucket, _SEED_KEY, upload_id))
    parts = []
    for n, part_body in enumerate((_MPU_PART1, _MPU_PART2), start=1):
        etag = s3.upload_part(
            Bucket=bucket, Key=_SEED_KEY, UploadId=upload_id, PartNumber=n, Body=part_body,
        )["ETag"]
        parts.append({"PartNumber": n, "ETag": etag})
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_SEED_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts},
    )
    return done["ETag"]


def _abort_upload(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort `upload_id` if it is still open; a completed upload (NoSuchUpload) is not an error."""
    from botocore.exceptions import ClientError

    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchUpload":
            raise


def _get_bytes(s3, bucket: str, key: str, **kw) -> tuple[bytes, dict]:
    resp = s3.get_object(Bucket=bucket, Key=key, **kw)
    body = resp["Body"].read()
    return body, {k: v for k, v in resp.items() if k not in ("Body", "ResponseMetadata")}


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object version and delete marker, then the bucket.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty. NoSuchBucket means a check already deleted it; any other
    failure raises so a failed teardown is never recorded as clean.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
