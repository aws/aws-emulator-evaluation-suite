"""s3-csvcols-checksum-mode-get-of-a-noncurrent-version-returns-its-own-checksum."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-checksum-mode-get-of-a-noncurrent-version-returns-its-own-checksum"
GROUP = "integrity"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Each version keeps the checksum it was written with: a SHA-256 CSV overwritten with a CRC32 one.

    A ChecksumMode=ENABLED GET of the first VersionId returns its SHA-256 and no CRC32, while the
    current version returns its CRC32 and no SHA-256, so a pinned download verifies its own bytes.
    """
    import base64
    import hashlib
    import zlib

    s3, bucket, _ = _carve_estate(ctx, seed=False)
    sha = base64.b64encode(hashlib.sha256(_SEED_BYTES).digest()).decode()
    crc = base64.b64encode(zlib.crc32(_SECOND_BYTES).to_bytes(4, "big")).decode()
    first = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BYTES, ChecksumAlgorithm="SHA256")
    second = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SECOND_BYTES, ChecksumAlgorithm="CRC32")
    assert (first.get("ChecksumSHA256"), second.get("ChecksumCRC32")) == (sha, crc), (
        f"each PutObject must acknowledge its own digest {(sha, crc)!r}; got "
        f"{(first.get('ChecksumSHA256'), second.get('ChecksumCRC32'))!r}"
    )

    body, meta = _get_bytes(s3, bucket, _SEED_KEY, VersionId=first["VersionId"], ChecksumMode="ENABLED")
    assert body == _SEED_BYTES, f"the first version must serve the seeded bytes; got {body[:80]!r}"
    old = {k: v for k, v in meta.items() if k.startswith("Checksum")}
    assert old == {"ChecksumSHA256": sha, "ChecksumType": "FULL_OBJECT"}, (
        f"the first version reports only the SHA-256 it was written with; got {old!r}"
    )

    body, meta = _get_bytes(s3, bucket, _SEED_KEY, ChecksumMode="ENABLED")
    assert body == _SECOND_BYTES, f"the current version must serve the overwrite; got {body[:80]!r}"
    cur = {k: v for k, v in meta.items() if k.startswith("Checksum")}
    assert cur == {"ChecksumCRC32": crc, "ChecksumType": "FULL_OBJECT"}, (
        f"the current version reports only its own CRC32; got {cur!r}"
    )


#: The seeded CSV, byte for byte: eight spaces of indentation on every data row and no trailing
#: newline, so a target that normalises whitespace changes what is served.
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
#: A sixth row appended by a later writer, so the second version is strictly longer than the first.
_SECOND_BYTES = _SEED_BYTES + b"\n        PROD006,Desk Lamp,Home,24.99,60,Adjustable LED desk lamp"


def _carve_estate(ctx, *, seed: bool = True):
    """One versioned, SSE-S3, public-access-blocked, TLS-only bucket, optionally seeded with the CSV.

    Returns (client, bucket, the seeding PutObject response or None).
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
    """Deny every action on the bucket over plain HTTP."""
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


def _get_bytes(s3, bucket: str, key: str, **kw) -> tuple[bytes, dict]:
    """(body, response metadata without Body/ResponseMetadata) of one GetObject."""
    resp = s3.get_object(Bucket=bucket, Key=key, **kw)
    body = resp["Body"].read()
    return body, {k: v for k, v in resp.items() if k not in ("Body", "ResponseMetadata")}


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    from botocore.exceptions import ClientError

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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
