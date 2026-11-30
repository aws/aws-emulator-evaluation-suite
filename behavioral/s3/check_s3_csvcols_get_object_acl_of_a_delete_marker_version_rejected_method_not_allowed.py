"""s3-csvcols-get-object-acl-of-a-delete-marker-version-rejected-method-not-allowed."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-get-object-acl-of-a-delete-marker-version-rejected-method-not-allowed"
GROUP = "versioned-download"
SERVICES = ["s3"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """GetObjectAcl on a delete marker's own VersionId is MethodNotAllowed, flagged the same way
    GetObject's refusal is; the positive control still reads the surviving version's ACL.
    """
    s3, bucket, put = _carve_estate(ctx)
    marker = s3.delete_object(Bucket=bucket, Key=_SEED_KEY)
    assert marker.get("VersionId") and marker["VersionId"] != put["VersionId"], (
        f"the delete marker carries its own VersionId; got {marker!r}"
    )
    control = s3.get_object_acl(Bucket=bucket, Key=_SEED_KEY, VersionId=put["VersionId"])
    assert control.get("Owner"), f"positive control: the data version's ACL still reads; got {control!r}"

    err, status, hdrs = _error(
        lambda: s3.get_object_acl(Bucket=bucket, Key=_SEED_KEY, VersionId=marker["VersionId"])
    )
    assert (err.get("Code"), err.get("Message"), status) == ("MethodNotAllowed", _METHOD_NOT_ALLOWED_MSG, 405), (
        f"GetObjectAcl on a delete-marker version must be MethodNotAllowed/405 with "
        f"{_METHOD_NOT_ALLOWED_MSG!r}; got {(err.get('Code'), err.get('Message'), status)!r}"
    )
    assert (err.get("Method"), err.get("ResourceType")) == ("GET", "DeleteMarker"), (
        f"the refusal must name the refused Method and the ResourceType DeleteMarker, the same "
        f"detail GetObject's own refusal carries; got {(err.get('Method'), err.get('ResourceType'))!r}"
    )
    assert (hdrs.get("x-amz-delete-marker"), hdrs.get("x-amz-version-id")) == ("true", marker["VersionId"]), (
        f"the refusal must flag the delete marker and echo its VersionId; headers were {hdrs!r}"
    )


# ===== self-contained plumbing =====
#: The seeded object, byte for byte as a BucketDeployment `Source.data` template
#: literal — including the eight spaces of source indentation that the template literal carries into
#: every data row and the absence of a trailing newline.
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

#: The message real AWS returns on MethodNotAllowed for a delete-marker's own resource.
_METHOD_NOT_ALLOWED_MSG = "The specified method is not allowed against this resource."


def _carve_estate(ctx, *, seed: bool = True):
    """One hardened bucket (versioned, SSE-S3, BLOCK_ALL, SSL-enforced) holding the seeded CSV.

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


def _error(fn) -> tuple[dict, int, dict]:
    """(the Error dict, HTTP status, lower-cased response headers) of the AWS error fn() raises.

    Raises when the call SUCCEEDS: an emulator accepting input real AWS rejects is the strongest
    signal there is, and returning "" would disguise it as something that reads like a naming
    difference.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        meta = exc.response.get("ResponseMetadata", {})
        hdrs = {k.lower(): v for k, v in (meta.get("HTTPHeaders") or {}).items()}
        return err, meta.get("HTTPStatusCode"), hdrs
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty. NoSuchBucket means a check already deleted it; any other
    failure must raise so a leaked bucket is never reported clean.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
