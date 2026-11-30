"""s3-csvcols-ranged-get-returns-only-the-header-line."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-ranged-get-returns-only-the-header-line"
GROUP = "download"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A Range GET for exactly the header's byte span returns only the header line, with Content-Range
    naming that slice against the object's real total size: the bytes served must be the bytes an
    earlier PutObject stored, not a normalised or truncated echo.
    """
    s3, bucket, _ = _carve_estate(ctx)
    header = _SEED_BYTES.split(b"\n", 1)[0]
    end = len(header) - 1
    body, meta = _get_bytes(s3, bucket, _SEED_KEY, Range=f"bytes=0-{end}")
    assert body == header, f"the range must return exactly the header line {header!r}; got {body!r}"
    assert meta.get("ContentRange") == f"bytes 0-{end}/{len(_SEED_BYTES)}", (
        f"Content-Range must name the slice and the full size; got {meta.get('ContentRange')!r}"
    )
    assert meta.get("ContentLength") == len(header), f"ContentLength must be the slice length; got {meta!r}"
    assert body.decode().split(",") == _HEADER, f"the header line parses to {_HEADER!r}; got {body!r}"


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
    """One hardened bucket holding the seeded CSV: versioned, SSE-S3, BLOCK_ALL, SSL-enforced.

    PutObject carries the content type an `aws s3 sync` of a `.csv` file would guess.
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
    """Delete every object VERSION and delete marker, then the bucket.

    The bucket is versioned, so deleting keys alone leaves noncurrent versions behind and
    delete_bucket fails BucketNotEmpty; NoSuchBucket means a check already deleted it.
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
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
