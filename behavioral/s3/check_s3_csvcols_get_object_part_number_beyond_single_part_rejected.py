"""s3-csvcols-get-object-part-number-beyond-single-part-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-get-object-part-number-beyond-single-part-rejected"
GROUP = "negative-boundary"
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
    """PartNumber=2 on a single-part object is InvalidPartNumber on GetObject; HeadObject rejects the
    identical request but its bodyless response surfaces the bare status string as the code instead,
    so a HEAD-only client must branch on the HTTP status rather than on GetObject's semantic code.
    """
    s3, bucket, _ = _carve_estate(ctx)
    body, meta = _get_bytes(s3, bucket, _SEED_KEY, PartNumber=1)
    assert body == _SEED_BYTES, f"positive control: part 1 of a single-part object is the whole body; got {body[:80]!r}"
    assert meta.get("ContentRange") == f"bytes 0-{len(_SEED_BYTES) - 1}/{len(_SEED_BYTES)}", (
        f"part 1 must report the full Content-Range; got {meta.get('ContentRange')!r}"
    )
    code = _error_code(lambda: s3.get_object(Bucket=bucket, Key=_SEED_KEY, PartNumber=2))
    assert code == "InvalidPartNumber", f"part 2 of a single-part object must be InvalidPartNumber; got {code!r}"

    head1 = s3.head_object(Bucket=bucket, Key=_SEED_KEY, PartNumber=1)
    assert head1["ContentLength"] == len(_SEED_BYTES), (
        f"HEAD part 1 of a single-part object must report the full length {len(_SEED_BYTES)}; "
        f"got {head1['ContentLength']}"
    )
    head_code, head_status = _error_code_and_status(
        lambda: s3.head_object(Bucket=bucket, Key=_SEED_KEY, PartNumber=2)
    )
    assert head_status == 416, f"HEAD part 2 of a single-part object must answer 416; got {head_status!r}"
    assert head_code == "416", (
        f"HEAD carries no XML error body, so botocore has no InvalidPartNumber code to recover and "
        f"falls back to the bare status string GetObject's semantic code replaces; got {head_code!r}"
    )


#: The seeded object, byte for byte as a BucketDeployment `Source.data` template
#: literal — including the eight spaces of source indentation that the template literal carries into
#: every data row and the absence of a trailing newline. The derivation below strips cells exactly as
#: the task's answer requires, so the bytes matter: an emulator that normalises whitespace
#: or appends a newline changes what is downloaded even when the answer survives.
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


def _carve_estate(ctx, *, seed: bool = True):
    """One hardened bucket holding the seeded CSV, built with boto3.

    The CDK `s3.Bucket` declares versioning, SSE-S3, BLOCK_ALL and enforceSSL; each becomes the API
    call CloudFormation would have made. The `BucketDeployment` becomes one PutObject with the
    content type its `aws s3 sync` would have guessed from the `.csv` extension. `autoDeleteObjects`
    becomes the cleanup below. Returns (client, bucket, the PutObject response or None).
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
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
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


def _error_code_and_status(fn) -> tuple[str, int]:
    """(error code, HTTP status) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        meta = exc.response.get("ResponseMetadata", {})
        return exc.response["Error"]["Code"], meta.get("HTTPStatusCode")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty. NoSuchBucket means a check already deleted it; any other
    failure raises so a leak is recorded rather than swallowed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
