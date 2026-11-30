"""s3-csvcols-enforce-ssl-policy-round-trips-and-is-not-public."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-csvcols-enforce-ssl-policy-round-trips-and-is-not-public"
GROUP = "config-round-trip"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """The enforceSSL bucket policy round-trips structurally (one Deny, s3:*, both resource ARNs
    as a list, the string-valued SecureTransport condition); GetBucketPolicyStatus says non-public.
    """
    import json

    s3, bucket, _ = _carve_estate(ctx, seed=False)

    doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    stmts = doc.get("Statement") or []
    assert len(stmts) == 1, f"exactly one statement was put; GetBucketPolicy returned {stmts!r}"
    st = stmts[0]
    assert st.get("Effect") == "Deny", f"the statement must stay a Deny; got {st!r}"
    assert st.get("Action") == "s3:*", f"the action must stay 's3:*'; got {st.get('Action')!r}"
    assert sorted(st.get("Resource") or []) == sorted(
        [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]), (
        f"both the bucket ARN and its object ARN must survive as a list; got {st.get('Resource')!r}"
    )
    assert st.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}, (
        f"the SecureTransport condition must round-trip with its string value; got {st.get('Condition')!r}"
    )

    status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
    assert status.get("IsPublic") is False, (
        f"a deny-only policy grants nothing, so the bucket must not be public; got {status!r}"
    )


#: Data rows carry eight leading spaces and there is no trailing newline; bytes are compared
#: exactly, so whitespace normalisation or an appended newline fails.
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

#: Derived by hand from the seed: six columns, five unique, category repeating "Electronics".
_HEADER = ["product_id", "name", "category", "price", "stock", "description"]
_UNIQUE = ["product_id", "name", "price", "stock", "description"]
_DUPLICATE = {"category": "Electronics"}


def _derive(body: bytes) -> dict:
    """Unique vs duplicate columns of a CSV body: cells stripped, blank rows dropped, first
    row is the header, a column is unique iff its values are all distinct."""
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
    """Create a versioned, SSE-S3, block-all, SSL-enforced bucket; if seed, PUT the CSV as text/csv.

    Returns (client, bucket, the PutObject response or None)."""
    import json

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-csvcols-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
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
    """The AWS error code fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Deleting keys alone leaves noncurrent versions and DeleteBucket fails BucketNotEmpty."""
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
