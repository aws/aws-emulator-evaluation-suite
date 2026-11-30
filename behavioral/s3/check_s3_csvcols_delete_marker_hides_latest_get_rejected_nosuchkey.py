"""s3-csvcols-delete-marker-hides-latest-get-rejected-nosuchkey."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-delete-marker-hides-latest-get-rejected-nosuchkey"
GROUP = "versioned-download"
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
    """After a plain delete the latest GET is rejected NoSuchKey, yet the pre-delete VersionId still
    derives the exact same unique/duplicate columns a download-and-identify job depends on — recovery
    by VersionId must restore the CSV's full semantics, not merely its raw bytes.
    """
    s3, bucket, put = _carve_estate(ctx)
    marker = s3.delete_object(Bucket=bucket, Key=_SEED_KEY)
    assert marker.get("DeleteMarker") is True, f"a delete in a versioned bucket creates a delete marker; got {marker!r}"
    code = _error_code(lambda: s3.get_object(Bucket=bucket, Key=_SEED_KEY))
    assert code == "NoSuchKey", f"a key whose latest version is a delete marker must be NoSuchKey; got {code!r}"
    body, _ = _get_bytes(s3, bucket, _SEED_KEY, VersionId=put["VersionId"])
    assert body == _SEED_BYTES, f"positive control: the pre-delete version still downloads; got {body[:80]!r}"
    recovered = _derive(body)
    assert (recovered["unique"], recovered["duplicate"]) == (_UNIQUE, _DUPLICATE), (
        "the pre-delete version must still derive the original unique/duplicate columns even though "
        f"the unqualified GET a plain download would use is rejected; derived {recovered!r}"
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

#: The facts the question demands, derived by hand from the seed above: six columns, five of them
#: unique per row, one (category) repeating "Electronics".
_HEADER = ["product_id", "name", "category", "price", "stock", "description"]
_UNIQUE = ["product_id", "name", "price", "stock", "description"]
_DUPLICATE = {"category": "Electronics"}


def _derive(body: bytes) -> dict:
    """Unique vs duplicate columns of a CSV body — the derivation the task asks for.

    The derivation: every cell stripped, blank rows dropped, the first row
    is the header, a column is unique iff its values form a set of the same size. Returned rather than
    asserted so every comparison is a graded assertion in run().
    """
    import collections
    import csv
    import io

    rows = [[c.strip() for c in r] for r in csv.reader(io.StringIO(body.decode()))
            if any(c.strip() for c in r)]
    header, data = rows[0], rows[1:]
    unique, dup = [], {}
    for i, col in enumerate(header):
        values = [r[i] for r in data]
        if len(set(values)) == len(values):
            unique.append(col)
        else:
            counts = collections.Counter(values)
            dup[col] = next(v for v, c in counts.items() if c > 1)
    return {"header": header, "rows": len(data), "unique": unique, "duplicate": dup}


def _carve_estate(ctx, *, seed: bool = True):
    """One versioned, SSE-S3, block-all, SSL-enforced bucket holding the seeded CSV.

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
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
