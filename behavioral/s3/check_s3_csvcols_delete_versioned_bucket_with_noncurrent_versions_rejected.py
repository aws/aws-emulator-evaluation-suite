"""s3-csvcols-delete-versioned-bucket-with-noncurrent-versions-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-delete-versioned-bucket-with-noncurrent-versions-rejected"
GROUP = "negative-boundary"
SERVICES = ["s3"]

#: AWS's own exact (code, message) for each refusal this check exercises.
_BUCKET_NOT_EMPTY = (
    "BucketNotEmpty",
    "The bucket you tried to delete is not empty. You must delete all versions in the bucket.",
)
_NO_SUCH_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")

_MANAGED_TAGS = {"sim2real:managed": "true", "sim2real:check": CHECK}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Deleting a key's delete marker un-deletes it: the key reappears in ListObjectsV2 with its
    original bytes, and DeleteBucket keeps refusing BucketNotEmpty for that reason alone — distinct
    from the noncurrent-only refusal that holds before the marker is touched.
    """
    s3, bucket, _ = _carve_estate(ctx)

    marker = s3.delete_object(Bucket=bucket, Key=_SEED_KEY)
    assert marker.get("DeleteMarker") is True, f"deleting the only key must lay a delete marker; got {marker!r}"
    marker_version = marker["VersionId"]
    listed = s3.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert listed == 0, f"after the delete marker the current listing is empty; KeyCount was {listed!r}"

    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == _BUCKET_NOT_EMPTY, (
        f"one noncurrent version plus its delete marker must block DeleteBucket with AWS's exact "
        f"BucketNotEmpty message; got {got!r}"
    )

    # Remove ONLY the delete marker: the underlying version becomes current again.
    s3.delete_object(Bucket=bucket, Key=_SEED_KEY, VersionId=marker_version)
    restored = s3.list_objects_v2(Bucket=bucket)
    assert restored.get("KeyCount") == 1, (
        f"removing the delete marker must restore the key to the current listing; got {restored!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_SEED_KEY)["Body"].read()
    assert body == _SEED_BYTES, "the restored current version must be the seed's exact bytes"

    got = _error(lambda: s3.delete_bucket(Bucket=bucket))
    assert got == _BUCKET_NOT_EMPTY, (
        f"a bucket holding a CURRENT object — the marker gone, not the noncurrent history — must "
        f"still refuse DeleteBucket with the same exact message; got {got!r}"
    )

    # Positive control: deleting the now-current version empties the bucket and the delete succeeds.
    page = s3.list_object_versions(Bucket=bucket)
    objs = [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in page.get("Versions") or []]
    assert len(objs) == 1, f"exactly the restored version must remain; got {objs!r}"
    s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    gone = s3.delete_bucket(Bucket=bucket)
    status = gone["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"positive control: DeleteBucket on the truly emptied bucket answered HTTP {status!r}"

    got = _error(lambda: s3.list_object_versions(Bucket=bucket))
    assert got == _NO_SUCH_BUCKET, f"the deleted bucket must answer NoSuchBucket to a further read; got {got!r}"


#: The seeded object, with the eight spaces of source indentation and the absence of a trailing
#: newline a CDK template literal carries into every row: an emulator that normalises whitespace or
#: appends a newline changes what GetObject returns even when the rest of this check's answer survives.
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
    """One hardened bucket holding the seeded CSV: versioned, SSE-S3, block-all, SSL-enforced, tagged.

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
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _MANAGED_TAGS.items()]},
    )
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty. NoSuchBucket means a check already deleted it.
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
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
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
