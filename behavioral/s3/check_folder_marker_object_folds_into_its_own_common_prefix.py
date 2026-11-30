"""folder-marker-object-folds-into-its-own-common-prefix."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "folder-marker-object-folds-into-its-own-common-prefix"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A zero-byte 'empty/' marker is a subdirectory at the root and an object inside its own prefix.

    A console "Create folder" write: the key rolls into CommonPrefixes at the root (absent from
    Contents) and is the sole zero-byte object under Prefix='empty/'.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="documents/sample.txt", Body=b"Hello world!!.")
    s3.put_object(Bucket=bucket, Key="empty/", Body=b"")

    root = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(root) == ["documents/", "empty/"], (
        f"the folder marker must surface as a subdirectory: expected ['documents/', 'empty/'], got "
        f"{_prefixes(root)!r}"
    )
    assert _keys(root) == [], f"the marker is not a root object; Contents was {_keys(root)!r}"

    inside = s3.list_objects_v2(Bucket=bucket, Prefix="empty/", Delimiter="/")
    contents = [(o["Key"], o["Size"]) for o in inside.get("Contents") or []]
    assert contents == [("empty/", 0)], (
        f"under Prefix='empty/' the marker is the one zero-byte object; got {contents!r}"
    )
    assert _prefixes(inside) == [], f"the marker has no children, got prefixes {_prefixes(inside)!r}"
    assert inside["KeyCount"] == 1, f"KeyCount={inside['KeyCount']!r}, expected 1"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is region-pinned S3 behaviour: there CreateBucket must OMIT LocationConstraint.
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
