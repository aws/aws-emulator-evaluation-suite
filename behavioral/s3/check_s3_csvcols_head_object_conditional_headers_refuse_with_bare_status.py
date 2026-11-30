"""s3-csvcols-head-object-conditional-headers-refuse-with-bare-status."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-head-object-conditional-headers-refuse-with-bare-status"
GROUP = "object-metadata"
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
    """HeadObject honours If-Match and If-None-Match against the current ETag: 412 and 304 with no body.

    After an overwrite the first ETag is stale, so If-Match on it is 412 and If-None-Match on it returns
    the new metadata, while the current ETag flips both answers.
    """
    s3, bucket, first = _carve_estate(ctx)
    second = s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SECOND_BYTES, ContentType="text/csv")

    ok = s3.head_object(Bucket=bucket, Key=_SEED_KEY, IfMatch=second["ETag"])
    assert (ok["ETag"], ok.get("VersionId"), ok["ContentLength"]) == (
        second["ETag"], second["VersionId"], len(_SECOND_BYTES)), (
        f"If-Match on the current ETag must return the current version's metadata; got "
        f"{(ok['ETag'], ok.get('VersionId'), ok['ContentLength'])!r}"
    )
    got = _error(lambda: s3.head_object(Bucket=bucket, Key=_SEED_KEY, IfMatch=first["ETag"]))
    assert got == ("412", "Precondition Failed"), (
        f"If-Match on the overwritten ETag must be a bare 412 Precondition Failed on HEAD; got {got!r}"
    )

    fresh = s3.head_object(Bucket=bucket, Key=_SEED_KEY, IfNoneMatch=first["ETag"])
    assert (fresh["ETag"], fresh.get("VersionId")) == (second["ETag"], second["VersionId"]), (
        f"If-None-Match on the stale ETag must return the current metadata; got "
        f"{(fresh['ETag'], fresh.get('VersionId'))!r}"
    )
    got = _error(lambda: s3.head_object(Bucket=bucket, Key=_SEED_KEY, IfNoneMatch=second["ETag"]))
    assert got == ("304", "Not Modified"), (
        f"If-None-Match on the current ETag must be a bare 304 Not Modified on HEAD; got {got!r}"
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
