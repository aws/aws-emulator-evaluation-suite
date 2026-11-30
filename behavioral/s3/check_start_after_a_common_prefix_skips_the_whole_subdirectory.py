"""start-after-a-common-prefix-skips-the-whole-subdirectory."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "start-after-a-common-prefix-skips-the-whole-subdirectory"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = ("a/1.txt", "b/2.txt", "c/3.txt", "readme")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartAfter='b/' resumes listing after the whole b/ subdirectory, though the key 'b/2.txt'
    sorts after 'b/'; StartAfter='b' still lists b/ since 'b' sorts before every key in it. A
    key-filter-then-group emulator wrongly reports b/ as present for StartAfter='b/'.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key in _SEED:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")

    before = s3.list_objects_v2(Bucket=bucket, Delimiter="/", StartAfter="b")
    assert _prefixes(before) == ["b/", "c/"], (
        f"StartAfter='b' sorts before every b/ key, so b/ must be listed; got {_prefixes(before)!r}"
    )
    at = s3.list_objects_v2(Bucket=bucket, Delimiter="/", StartAfter="b/")
    assert _prefixes(at) == ["c/"], (
        f"StartAfter='b/' resumes after the whole b/ group; expected ['c/'], got {_prefixes(at)!r}"
    )
    assert at.get("StartAfter") == "b/", f"the response echoes StartAfter={at.get('StartAfter')!r}"
    assert _keys(at) == ["readme"], f"the root key after 'b/' is readme; got {_keys(at)!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is CreateBucket's implicit default region; passing a LocationConstraint for it is rejected.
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
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchBucketPolicy"):
            raise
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
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
