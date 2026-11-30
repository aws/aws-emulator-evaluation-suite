"""prefix-and-delimiter-list-second-level-subdirectories."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "prefix-and-delimiter-list-second-level-subdirectories"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = {
    "documents/sample.txt": b"Hello world!!.",
    "documents/archive/old.txt": b"older",
    "documents/archive/2023/q4.txt": b"q4",
    "documents/drafts/next.txt": b"draft",
    "documentsX/stray.txt": b"shares the prefix string but not the directory",
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Prefix='documents/' + Delimiter='/' rolls up only the level directly below documents/, and a
    bare Prefix='documents' (no trailing slash) groups the documentsX/ sibling by literal string match.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    resp = s3.list_objects_v2(Bucket=bucket, Prefix="documents/", Delimiter="/")
    assert _prefixes(resp) == ["documents/archive/", "documents/drafts/"], (
        f"the second-level subdirectories of documents/ are archive/ and drafts/; got "
        f"{_prefixes(resp)!r}"
    )
    assert _keys(resp) == ["documents/sample.txt"], (
        f"only documents/sample.txt sits directly under documents/; got {_keys(resp)!r}"
    )
    assert resp.get("Prefix") == "documents/", f"the response echoes Prefix={resp.get('Prefix')!r}"

    # A prefix WITHOUT the trailing delimiter groups the sibling directory too: that is the literal
    # string semantics, and it is what makes the trailing slash load-bearing.
    bare = s3.list_objects_v2(Bucket=bucket, Prefix="documents", Delimiter="/")
    assert _prefixes(bare) == ["documents/", "documentsX/"], (
        f"Prefix='documents' (no slash) should roll up to ['documents/', 'documentsX/'], got "
        f"{_prefixes(bare)!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _keys(resp: dict) -> list[str]:
    """The object keys of one listing page, in the order the service returned them."""
    return [o["Key"] for o in resp.get("Contents") or []]


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket.

    Versions matter here: these buckets are versioned like the estate's, and a bucket holding only
    noncurrent versions still refuses DeleteBucket with BucketNotEmpty, which ctx.on_cleanup would
    swallow, leaking the bucket silently.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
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
