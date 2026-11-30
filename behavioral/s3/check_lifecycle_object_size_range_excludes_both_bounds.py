"""lifecycle-object-size-range-excludes-both-bounds."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-object-size-range-excludes-both-bounds"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

_LOW, _HIGH = 10, 20
_RULE = {
    "ID": "size-window",
    "Status": "Enabled",
    "Filter": {"And": {"ObjectSizeGreaterThan": _LOW, "ObjectSizeLessThan": _HIGH}},
    "Expiration": {"Days": 9},
}

_RULE_ID_IN_HEADER = re.compile(r'rule-id="([^"]+)"$')


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcsz-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _remove(s3, name: str) -> None:
    """Empty the bucket and delete it; any error other than NoSuchBucket propagates."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _bound(ctx, floor: float) -> float:
    """Seconds a wait may take, leaving the teardown a minute of the check's time."""
    left = ctx.time_left()
    return max(floor, 240.0 if left is None else left - 60.0)


def _rule_of(s3, bucket: str, key: str):
    """The rule id x-amz-expiration names for an object, or None when no rule applies."""
    raw = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if raw is None:
        return None
    m = _RULE_ID_IN_HEADER.search(raw)
    assert m, f"x-amz-expiration on {key!r} names no rule-id: {raw!r}"
    return m.group(1)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ObjectSizeGreaterThan and ObjectSizeLessThan are strict: with a 10..20 byte range, objects of
    11 and 19 bytes get the rule's x-amz-expiration and objects of exactly 10 and 20 bytes get none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_RULE]})

    until = time.monotonic() + _bound(ctx, 30.0)
    rules = None
    while time.monotonic() < until:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            rules = None
        if rules:
            break
        time.sleep(2)
    assert rules and rules[0]["Filter"] == _RULE["Filter"], f"stored rules {rules!r}"

    # Each object's expiration is fixed at write time; keep writing in-range objects until the
    # rule stamps one, so a missing stamp at a bound cannot be a configuration not yet in force.
    until = time.monotonic() + _bound(ctx, 30.0)
    tries, seen = 0, None
    while time.monotonic() < until:
        tries += 1
        key = f"warm/{tries:03d}"
        s3.put_object(Bucket=bucket, Key=key, Body=b"m" * 15)
        seen = _rule_of(s3, bucket, key)
        if seen is not None:
            break
        time.sleep(2)
    assert seen == "size-window", f"a 15-byte object was not stamped after {tries} writes: {seen!r}"

    sizes = {"at-low": _LOW, "above-low": _LOW + 1, "below-high": _HIGH - 1, "at-high": _HIGH}
    for key, size in sizes.items():
        s3.put_object(Bucket=bucket, Key=key, Body=b"m" * size)

    got = {key: _rule_of(s3, bucket, key) for key in sizes}
    want = {"at-low": None, "above-low": "size-window", "below-high": "size-window", "at-high": None}
    assert got == want, (
        f"by size {sizes!r}, x-amz-expiration rule ids were {got!r}; expected {want!r} "
        f"(both bounds exclusive)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
