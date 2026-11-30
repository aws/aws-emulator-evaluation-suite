"""delimiter-listing-returns-immediate-prefixes-only."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "delimiter-listing-returns-immediate-prefixes-only"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

#: The estate's seeded object (verbatim) plus three keys that make "immediate" discriminating: a
#: second-level key under the same prefix, a three-level key under another, and a root object.
_SEED = {
    "documents/sample.txt": b"Hello world!!.",
    "documents/archive/old.txt": b"older",
    "media/photos/2024/a.jpg": b"jpeg",
    "readme.txt": b"root",
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Delimiter='/' groups nested keys by their FIRST path segment, keeping root keys in Contents.

    Two independent prefix groups, one nested three levels deep, must each collapse correctly, and
    KeyCount must sum the resulting prefixes and keys without the groups bleeding into each other.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key, body in _SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body)

    resp = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(resp) == ["documents/", "media/"], (
        f"immediate subdirectories should be ['documents/', 'media/'] in UTF-8 order, got "
        f"{_prefixes(resp)!r}"
    )
    assert _keys(resp) == ["readme.txt"], (
        f"only the root object belongs in Contents; got {_keys(resp)!r}"
    )
    deeper = [p for p in _prefixes(resp) if p.count("/") > 1]
    assert deeper == [], f"a delimiter listing surfaced deeper prefixes {deeper!r}"
    assert resp["KeyCount"] == 3, (
        f"KeyCount must be 2 prefixes + 1 key = 3, got {resp['KeyCount']!r}"
    )

    # The flat listing still holds every key, so the grouping hid nothing.
    flat = s3.list_objects_v2(Bucket=bucket)
    assert _keys(flat) == sorted(_SEED), (
        f"the undelimited listing returned {_keys(flat)!r}, expected every seeded key {sorted(_SEED)!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-behav", "Value": "true"}]})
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

    Deleting by version, not by key, empties a bucket even if something enabled versioning on it
    after creation; a bucket holding only noncurrent versions still refuses DeleteBucket with
    BucketNotEmpty.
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
        return  # the check already deleted it
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
