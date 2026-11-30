"""lifecycle-size-filter-bounds-exclude-objects-of-exactly-either-size."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-size-filter-bounds-exclude-objects-of-exactly-either-size"
GROUP = "lifecycle"
SERVICES = ["s3"]

_LOW, _HIGH, _DAYS = 64, 128, 3
_RULE = "mid-sized-only"
_STAMP = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ObjectSizeGreaterThan and ObjectSizeLessThan are exclusive: an object of exactly either size
    gets no x-amz-expiration, while one byte inside each bound is stamped with the rule's expiry.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    rule = {"ID": _RULE, "Status": "Enabled", "Expiration": {"Days": _DAYS},
            "Filter": {"And": {"Prefix": "", "ObjectSizeGreaterThan": _LOW,
                               "ObjectSizeLessThan": _HIGH}}}
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [r["ID"] for r in stored] == [_RULE], f"the stored rules are {stored!r}"

    # The stamp is decided when an object is written: rewrite an in-range probe until the rule
    # is in force, so the boundary objects below are judged by it.
    _write_until_stamped(ctx, s3, bucket, "probe.bin", _LOW + 10)

    sizes = {"at-low.bin": _LOW, "above-low.bin": _LOW + 1,
             "below-high.bin": _HIGH - 1, "at-high.bin": _HIGH}
    for key, size in sizes.items():
        s3.put_object(Bucket=bucket, Key=key, Body=b"z" * size)

    for key in ("above-low.bin", "below-high.bin"):
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head["ContentLength"] == sizes[key], f"{key} holds {head['ContentLength']} bytes"
        stamp = head.get("Expiration")
        parsed = _STAMP.match(stamp or "")
        assert parsed, f"{key} ({sizes[key]} bytes) lies inside the bounds but carried {stamp!r}"
        assert parsed["rule"] == _RULE, f"{key} names rule {parsed['rule']!r}"
        got = dt.datetime.strptime(parsed["date"], "%a, %d %b %Y %H:%M:%S GMT").replace(
            tzinfo=dt.timezone.utc)
        want = _due(head["LastModified"], _DAYS)
        assert got == want, f"{key} expires {got.isoformat()}, expected {want.isoformat()}"

    for key in ("at-low.bin", "at-high.bin"):
        head = s3.head_object(Bucket=bucket, Key=key)
        assert head["ContentLength"] == sizes[key], f"{key} holds {head['ContentLength']} bytes"
        assert "Expiration" not in head, (
            f"{key} is exactly {sizes[key]} bytes, a bound the filter excludes, yet carried "
            f"{head['Expiration']!r}"
        )


def _due(created, days):
    """Creation time plus ``days``, rounded up to the next midnight UTC."""
    moment = created.astimezone(dt.timezone.utc) + dt.timedelta(days=days)
    midnight = moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight if midnight == moment else midnight + dt.timedelta(days=1)


def _write_until_stamped(ctx, s3, bucket, key, size):
    """Rewrite ``key`` with backoff until HeadObject shows an x-amz-expiration stamp."""
    left = ctx.time_left()
    budget = 480.0 if left is None else max(30.0, min(480.0, left / 2))
    deadline = time.monotonic() + budget
    pause, head = 2.0, None
    for _ in range(25):
        s3.put_object(Bucket=bucket, Key=key, Body=b"p" * size)
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration"):
            return head
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"a {size}-byte object inside the size bounds was never stamped within "
                         f"{budget:.0f}s; last HeadObject Expiration {head and head.get('Expiration')!r}")


def _drop_bucket(s3, bucket):
    """Delete every object version in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3):
    """A new tagged bucket in the check's Region, deleted at cleanup."""
    bucket = ctx.unique_name("sim2real-lcsize-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
