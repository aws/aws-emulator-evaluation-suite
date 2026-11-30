"""s3-csvcols-ranged-get-of-a-noncurrent-version-clamps-to-that-versions-size."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-ranged-get-of-a-noncurrent-version-clamps-to-that-versions-size"
GROUP = "negative-boundary"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Range spanning past a noncurrent version's last byte clamps to THAT version's end and size,
    not the current, longer version's, even though the same span is fully satisfiable there.
    """
    s3, bucket, first = _carve_estate(ctx)
    second = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SECOND_BYTES, ContentType="text/csv")
    old_size, new_size = len(_SEED_BYTES), len(_SECOND_BYTES)
    start, end = old_size - 10, old_size + 30
    assert end < new_size - 1, "test setup: the span must stay fully inside the current version"
    span = f"bytes={start}-{end}"

    clamped, meta = _get_bytes(s3, bucket, _SEED_KEY, VersionId=first["VersionId"], Range=span)
    assert (clamped, meta.get("ContentRange"), meta.get("VersionId")) == (
        _SEED_BYTES[start:old_size], f"bytes {start}-{old_size - 1}/{old_size}", first["VersionId"]), (
        f"{span!r} on the first, {old_size}-byte version must clamp to ITS last byte, not read into "
        f"bytes only the overwrite has; got {(clamped, meta.get('ContentRange'), meta.get('VersionId'))!r}"
    )
    assert meta.get("ContentLength") == len(clamped) == old_size - start, (
        f"ContentLength must be the clamped length ({old_size - start}), not the requested "
        f"{end - start + 1}; got {meta.get('ContentLength')!r}"
    )

    full, meta2 = _get_bytes(s3, bucket, _SEED_KEY, Range=span)
    assert (full, meta2.get("ContentRange"), meta2.get("VersionId")) == (
        _SECOND_BYTES[start:end + 1], f"bytes {start}-{end}/{new_size}", second["VersionId"]), (
        f"the identical {span!r} against the current, {new_size}-byte version must be served in "
        f"full, unclamped; got {(full, meta2.get('ContentRange'), meta2.get('VersionId'))!r}"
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
