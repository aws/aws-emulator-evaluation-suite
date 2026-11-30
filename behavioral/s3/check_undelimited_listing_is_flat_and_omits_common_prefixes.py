"""undelimited-listing-is-flat-and-omits-common-prefixes."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "undelimited-listing-is-flat-and-omits-common-prefixes"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = ("documents/sample.txt", "documents/archive/old.txt", "readme.txt")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Without a Delimiter the listing is flat: every key in Contents, no CommonPrefixes, no echoed Delimiter.

    Directories exist only when a delimiter asks for them; an emulator that precomputes them anyway is caught here.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key in _SEED:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")

    flat = s3.list_objects_v2(Bucket=bucket)
    assert _keys(flat) == sorted(_SEED), f"expected every key {sorted(_SEED)!r}, got {_keys(flat)!r}"
    assert flat["KeyCount"] == len(_SEED), f"KeyCount={flat['KeyCount']!r}, expected {len(_SEED)}"
    assert "CommonPrefixes" not in flat, (
        f"an undelimited listing carried CommonPrefixes={flat.get('CommonPrefixes')!r}; the member "
        f"must be absent"
    )
    assert "Delimiter" not in flat, f"no delimiter was sent, yet the response echoes {flat.get('Delimiter')!r}"

    delimited = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(delimited) == ["documents/"], (
        f"the same bucket with Delimiter='/' must roll up to ['documents/'], got {_prefixes(delimited)!r}"
    )


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 is the one region CreateBucket rejects a matching LocationConstraint for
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
    """Delete the bucket policy, every object version and delete marker, then the bucket.

    A bucket holding only noncurrent versions still refuses DeleteBucket with BucketNotEmpty, so
    emptying by version rather than by key covers both a plain and a versioned bucket.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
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
