"""get-object-on-a-subdirectory-prefix-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "get-object-on-a-subdirectory-prefix-rejected"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_ESTATE_KEY = "documents/sample.txt"
_ESTATE_BODY = b"Hello world!!."


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetObject and HeadObject on a listed CommonPrefix fail NoSuchKey/404: the prefix is derived
    from a real key, not a stored object, so reading it as a key must fail while the object under
    it, and a later listing, both still read correctly with nothing newly materialized."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_ESTATE_KEY, Body=_ESTATE_BODY)

    listed = _prefixes(s3.list_objects_v2(Bucket=bucket, Delimiter="/"))
    assert listed == ["documents/"], f"the listing should derive ['documents/'], got {listed!r}"

    got = _error(lambda: s3.get_object(Bucket=bucket, Key=listed[0]))
    assert got == ("NoSuchKey", "The specified key does not exist."), (
        f"GetObject on the derived prefix returned {got!r}, "
        f"expected ('NoSuchKey', 'The specified key does not exist.')"
    )

    try:
        s3.head_object(Bucket=bucket, Key=listed[0])
        head_status = 200
    except ClientError as exc:
        head_status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert head_status == 404, f"HeadObject on the derived prefix answered HTTP {head_status!r}, expected 404"

    body = s3.get_object(Bucket=bucket, Key=_ESTATE_KEY)["Body"].read()
    assert body == _ESTATE_BODY, f"positive control: the object reads {body!r}, expected {_ESTATE_BODY!r}"
    keys = _keys(s3.list_objects_v2(Bucket=bucket))
    assert keys == [_ESTATE_KEY], f"the failed reads must not have created a marker; keys are {keys!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 is the one region CreateBucket rejects a LocationConstraint for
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return  # the bucket is already gone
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
