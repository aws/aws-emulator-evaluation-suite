"""enforce-ssl-bucket-policy-round-trips."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "enforce-ssl-bucket-policy-round-trips"
GROUP = "estate-configuration"
SERVICES = ["s3"]

#: S3's refusal of a bucket with no policy, as real S3 returns it.
_NO_SUCH_BUCKET_POLICY = ("NoSuchBucketPolicy", "The bucket policy does not exist")


def _policy(bucket: str) -> dict:
    """The statement CDK's `enforceSSL: true` synthesises, against this check's bucket."""
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The enforce-SSL deny policy round-trips statement for statement, with its nested Condition
    block and two-element Resource list intact, and deleting it clears it."""
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)

    absent = _error(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert absent == _NO_SUCH_BUCKET_POLICY, f"a new bucket has no policy; GetBucketPolicy raised {absent!r}"

    want = _policy(bucket)
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(want))
    got = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert got["Version"] == "2012-10-17", f"policy Version read back as {got['Version']!r}"
    assert got["Statement"] == want["Statement"], (
        f"the stored policy reads back as {got['Statement']!r}, expected {want['Statement']!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    gone = _error(lambda: s3.get_bucket_policy(Bucket=bucket))
    assert gone == _NO_SUCH_BUCKET_POLICY, (
        f"after DeleteBucketPolicy, GetBucketPolicy must raise NoSuchBucketPolicy; got {gone!r}"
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises.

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
