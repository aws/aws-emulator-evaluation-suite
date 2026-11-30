"""s3-txtsim-list-objects-max-keys-pages-every-text-key."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-txtsim-list-objects-max-keys-pages-every-text-key"
GROUP = "objects"
SERVICES = ["s3"]

SEEDS = {
    "archive_data.txt": b"Archived records from 2021 migration",
    "prod_data.txt": b"Production data for e-commerce system",
    "samplefile.txt": b"Hello, this is a sample text file!",
}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ListObjectsV2 with MaxKeys=1 yields one text key per page in order, truncated on every page
    but the last, and GetObject on each key the walk discovers returns its seeded body byte-exact —
    the retrieval a page-by-page key walk performs as it goes, not just the key names it collects.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-prod")
    s3 = _s3(ctx)
    for key, body in SEEDS.items():
        s3.put_object(Bucket=name, Key=key, Body=body)

    pages, flags, bodies = [], [], {}
    token = None
    for _ in range(len(SEEDS) + 2):  # bounded: a token on the last page must not spin forever
        resp = s3.list_objects_v2(Bucket=name, MaxKeys=1, **({"ContinuationToken": token} if token else {}))
        page_keys = [o["Key"] for o in resp.get("Contents") or []]
        pages.append(page_keys)
        flags.append((resp.get("IsTruncated"), resp.get("KeyCount"), bool(resp.get("NextContinuationToken"))))
        for key in page_keys:
            bodies[key] = s3.get_object(Bucket=name, Key=key)["Body"].read()
        token = resp.get("NextContinuationToken")
        if not token:
            break
    assert pages == [[k] for k in sorted(SEEDS)], (
        f"MaxKeys=1 must yield one key per page in order {sorted(SEEDS)!r}; pages were {pages!r}"
    )
    assert flags == [(True, 1, True), (True, 1, True), (False, 1, False)], (
        f"(IsTruncated, KeyCount, has NextContinuationToken) per page must be truncated twice and "
        f"final once; observed {flags!r}"
    )
    assert bodies == SEEDS, (
        f"GetObject on every key the walk discovers must return its seeded body byte-exact; got {bodies!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _s3(ctx, region=None):
    return ctx.client("s3", region=region) if region else ctx.client("s3")


def _make_bucket(ctx, name: str, *, region=None, harden=True) -> str:
    """Create `name` in `region` (default: the check's region)
    — versioned, SSE-S3 by default, all public access blocked — and register its purge FIRST.

    us-east-1 is the one region whose CreateBucket takes NO LocationConstraint; every other region
    requires one naming itself.
    """
    region = region or ctx.region
    s3 = _s3(ctx, region)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    kwargs = {"Bucket": name}
    # region-pinned contract: us-east-1 is the one region whose CreateBucket omits the constraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    _poll_until(lambda: _bucket_answers(s3, name), bool, timeout_s=60.0,
                description=f"bucket {name} answers HeadBucket")
    if harden:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return name


def _bucket_answers(s3, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; re-raise anything but NotFound."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
