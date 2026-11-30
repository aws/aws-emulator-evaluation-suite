"""lifecycle-and-prefix-with-size-range-stamps-only-objects-meeting-all-three."""
from __future__ import annotations

import datetime
import email.utils
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-and-prefix-with-size-range-stamps-only-objects-meeting-all-three"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

_RULE_ID = "sized-logs"
_PREFIX = "logs/"
_ABOVE = 64
_BELOW = 512
_DAYS = 3

_HEADER = re.compile(r'^expiry-date="(?P<when>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may use: cap_s, held under the runner's remaining budget, never below 5 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the lifecycle rules, every object, then the bucket; a missing bucket is already gone."""
    try:
        s3.delete_bucket_lifecycle(Bucket=bucket)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stamp(head: dict):
    """(expiry instant, rule id) from HeadObject's Expiration, or None when S3 sent no header."""
    raw = head.get("Expiration")
    if raw is None:
        return None
    parts = _HEADER.match(raw)
    assert parts, f"Expiration header {raw!r} is not expiry-date=\"...\", rule-id=\"...\""
    return email.utils.parsedate_to_datetime(parts["when"]), parts["rule"]


def _midnight_after(written: datetime.datetime, days: int) -> datetime.datetime:
    """Write time plus days, moved up to the next 00:00 UTC, as lifecycle expiry is computed."""
    due = written.astimezone(datetime.timezone.utc) + datetime.timedelta(days=days)
    floor = due.replace(hour=0, minute=0, second=0, microsecond=0)
    return floor if floor == due else floor + datetime.timedelta(days=1)


def _first_stamped(ctx, s3, bucket: str, body: bytes):
    """Write fresh matching keys until one carries an Expiration header; return (key, head).

    A new configuration reaches the per-object evaluator some time after it reads back, and the
    header is decided per write, so each round writes a new key."""
    limit = _wait_cap(ctx, 420.0)
    start = time.monotonic()
    round_no = 0
    while True:
        round_no += 1
        key = f"{_PREFIX}inside-{round_no:03d}"
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration") is not None:
            return key, head
        if time.monotonic() - start > limit or round_no >= 25:
            raise AssertionError(
                f"no object matching prefix and size range was stamped after {round_no} writes "
                f"over {time.monotonic() - start:.0f}s; last HeadObject Expiration "
                f"{head.get('Expiration')!r}"
            )
        time.sleep(2.0 * min(round_no, 8))


@tags("axis:happy-path", "cap:c4", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A lifecycle rule whose And filter joins a prefix with a size range stamps x-amz-expiration
    only on objects under the prefix whose size lies strictly inside the range.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lfa-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    rule = {
        "ID": _RULE_ID,
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": _PREFIX, "ObjectSizeGreaterThan": _ABOVE,
                           "ObjectSizeLessThan": _BELOW}},
        "Expiration": {"Days": _DAYS},
    }
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [rule]})
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [r["Filter"] for r in stored] == [rule["Filter"]], (
        f"GetBucketLifecycleConfiguration returned filters {[r.get('Filter') for r in stored]!r}, "
        f"expected {[rule['Filter']]!r}"
    )

    inside = b"m" * 200
    key, head = _first_stamped(ctx, s3, bucket, inside)
    when, rule_id = _stamp(head)
    assert rule_id == _RULE_ID, f"{key!r} names rule {rule_id!r}, expected {_RULE_ID!r}"
    expected = _midnight_after(head["LastModified"], _DAYS)
    assert when == expected, (
        f"{key!r} expires {when.isoformat()}, expected {expected.isoformat()} (write time + "
        f"{_DAYS} days, up to the next midnight UTC)"
    )

    # Each of these misses exactly one of the three conditions; one more matches all of them.
    cases = {
        f"{_PREFIX}too-small": (b"s" * 10, False),
        f"{_PREFIX}at-lower-bound": (b"l" * _ABOVE, False),
        f"{_PREFIX}just-above-lower": (b"a" * (_ABOVE + 1), True),
        f"{_PREFIX}at-upper-bound": (b"u" * _BELOW, False),
        f"{_PREFIX}too-large": (b"b" * 2048, False),
        "data/right-size": (inside, False),
        "xlogs/right-size": (inside, False),
    }
    seen = {}
    for name, (payload, _) in cases.items():
        s3.put_object(Bucket=bucket, Key=name, Body=payload)
        stamp = _stamp(s3.head_object(Bucket=bucket, Key=name))
        seen[name] = None if stamp is None else stamp[1]
    wanted = {name: (_RULE_ID if hit else None) for name, (_, hit) in cases.items()}
    assert seen == wanted, (
        f"rule ids stamped per key were {seen!r}; expected {wanted!r} for prefix {_PREFIX!r} and "
        f"sizes strictly between {_ABOVE} and {_BELOW} bytes"
    )

    # GetObject reports the same rule as HeadObject for the matching key.
    got = s3.get_object(Bucket=bucket, Key=key)
    got["Body"].read()
    assert _stamp(got) == (when, rule_id), (
        f"GetObject Expiration {got.get('Expiration')!r} differs from HeadObject's {head.get('Expiration')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
