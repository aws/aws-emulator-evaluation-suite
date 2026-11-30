"""s3-csvcols-reput-over-a-delete-marker-demotes-the-marker-to-noncurrent."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-reput-over-a-delete-marker-demotes-the-marker-to-noncurrent"
GROUP = "versioned-download"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Re-uploading a deleted CSV makes the new version IsLatest and leaves the delete marker listed as noncurrent.

    The key is downloadable again only if the marker stops being current; the history must still hold
    the marker and the original version, each with IsLatest false.
    """
    s3, bucket, first = _carve_estate(ctx)
    deleted = s3.delete_object(Bucket=bucket, Key=_SEED_KEY)
    assert deleted.get("DeleteMarker") is True and deleted.get("VersionId"), (
        f"an unversioned delete in a versioned bucket must mint a delete marker; got {deleted!r}"
    )
    marker_id = deleted["VersionId"]

    again = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SECOND_BYTES, ContentType="text/csv")
    assert again["VersionId"] not in (first["VersionId"], marker_id), (
        f"the re-upload must mint a new VersionId; got {again['VersionId']!r}"
    )

    resp = s3.list_object_versions(Bucket=bucket, Prefix=_SEED_KEY)
    versions = [(v["VersionId"], v["IsLatest"], v["Size"]) for v in resp.get("Versions") or []]
    assert versions == [(again["VersionId"], True, len(_SECOND_BYTES)), (first["VersionId"], False, len(_SEED_BYTES))], (
        f"the re-upload must be the latest version above the original; got {versions!r}"
    )
    markers = [(m["VersionId"], m["IsLatest"]) for m in resp.get("DeleteMarkers") or []]
    assert markers == [(marker_id, False)], (
        f"the delete marker must stay in the history but no longer be latest; got {markers!r}"
    )

    body, meta = _get_bytes(s3, bucket, _SEED_KEY)
    assert (body, meta.get("VersionId")) == (_SECOND_BYTES, again["VersionId"]), (
        f"a plain GET must serve the re-uploaded CSV {again['VersionId']!r}; got {len(body)} bytes "
        f"of version {meta.get('VersionId')!r}"
    )
    listed = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=_SEED_KEY).get("Contents") or []]
    assert listed == [_SEED_KEY], f"the key must be listed as current again; ListObjectsV2 shows {listed!r}"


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
