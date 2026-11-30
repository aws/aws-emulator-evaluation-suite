"""s3-lifecycle-size-range-excludes-objects-at-its-bounds."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lifecycle-size-range-excludes-objects-at-its-bounds"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

#: Upper bound on the wait for a new lifecycle rule to reach the object view (HeadObject); that
#: view converges separately from GetBucketLifecycleConfiguration and can take minutes.
_STAMP_CAP_S = 600.0

_FLOOR, _CEILING, _DAYS, _RULE = 100, 300, 3, "mid-sized"
_EXPIRY = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _bucket(ctx, s3) -> str:
    """A new bucket in ctx.region; its teardown removes every object first."""
    name = ctx.unique_name("sim2real-lcbd-")
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, name))
    return name


def _empty_then_delete(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _wait_cap(ctx) -> float:
    return min(_STAMP_CAP_S, max(10.0, (ctx.time_left() or _STAMP_CAP_S) - 60.0))


def _stamp(s3, bucket: str, key: str):
    """(expiry date, rule id) from HeadObject's x-amz-expiration, or None without one; plus the head."""
    head = s3.head_object(Bucket=bucket, Key=key)
    raw = head.get("Expiration")
    if raw is None:
        return None, head
    m = _EXPIRY.match(raw)
    assert m, f"x-amz-expiration on {key!r} has an unexpected form: {raw!r}"
    return (m.group(1), m.group(2)), head


def _due(last_modified: dt.datetime) -> str:
    """Creation day plus the rule's days, rounded up to the next midnight UTC, in HTTP-date form."""
    day = last_modified.astimezone(dt.timezone.utc).date() + dt.timedelta(days=_DAYS + 1)
    return dt.datetime(day.year, day.month, day.day).strftime("%a, %d %b %Y %H:%M:%S GMT")


def _until_stamped(ctx, s3, bucket: str, key: str):
    budget = _wait_cap(ctx)
    deadline = time.monotonic() + budget
    while True:
        got, head = _stamp(s3, bucket, key)
        if got is not None:
            return got, head
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} carried no x-amz-expiration within {budget:.0f}s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ObjectSizeGreaterThan and ObjectSizeLessThan are exclusive: objects one byte inside the range
    get the rule's x-amz-expiration, while objects exactly at either bound get none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    rule = {
        "ID": _RULE,
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": "sized/", "ObjectSizeGreaterThan": _FLOOR,
                           "ObjectSizeLessThan": _CEILING}},
        "Expiration": {"Days": _DAYS},
    }
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})

    # The rule reaches HeadObject on its own schedule: wait until a mid-range object shows it.
    s3.put_object(Bucket=bucket, Key="sized/probe", Body=b"p" * 200)
    got, head = _until_stamped(ctx, s3, bucket, "sized/probe")
    assert got == (_due(head["LastModified"]), _RULE), f"the 200-byte probe was stamped {got!r}"

    sizes = {"sized/at-floor": _FLOOR, "sized/at-ceiling": _CEILING,
             "sized/above-floor": _FLOOR + 1, "sized/below-ceiling": _CEILING - 1}
    for key, size in sizes.items():
        s3.put_object(Bucket=bucket, Key=key, Body=b"b" * size)

    for key in ("sized/above-floor", "sized/below-ceiling"):
        got, head = _until_stamped(ctx, s3, bucket, key)
        assert head["ContentLength"] == sizes[key], f"{key!r} is {head['ContentLength']!r} bytes"
        assert got == (_due(head["LastModified"]), _RULE), (
            f"{key!r} ({sizes[key]} bytes, inside the range) was stamped {got!r}"
        )

    for key in ("sized/at-floor", "sized/at-ceiling"):
        for _ in range(3):
            got, head = _stamp(s3, bucket, key)
            assert head["ContentLength"] == sizes[key], f"{key!r} is {head['ContentLength']!r} bytes"
            assert got is None, (
                f"{key!r} ({sizes[key]} bytes, exactly at a bound) was stamped {got!r}; "
                "the bounds exclude their own value"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
