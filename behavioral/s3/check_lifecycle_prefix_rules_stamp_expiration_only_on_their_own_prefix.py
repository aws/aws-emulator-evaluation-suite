"""lifecycle-prefix-rules-stamp-expiration-only-on-their-own-prefix."""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-prefix-rules-stamp-expiration-only-on-their-own-prefix"
GROUP = "lifecycle"
SERVICES = ["s3"]

_RULES = {"retire-reports": ("reports/", 2), "retire-scratch": ("scratch/", 6)}
_KEYS = {"reports/q1.csv": "retire-reports", "scratch/tmp.bin": "retire-scratch",
         "archive/keep.txt": None}
_HEADER = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object of ``bucket``, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _expected_expiry(last_modified: datetime, days: int) -> datetime:
    """Creation time plus ``days``, rounded up to the next midnight UTC."""
    later = last_modified.astimezone(timezone.utc) + timedelta(days=days)
    return datetime(later.year, later.month, later.day, tzinfo=timezone.utc) + timedelta(days=1)


def _expiration_of(s3, bucket: str, key: str, budget_s: float) -> str:
    """The Expiration header HeadObject returns for ``key`` once the rules apply to it."""
    deadline = time.monotonic() + budget_s
    while True:
        value = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"HeadObject on {key!r} carried no Expiration within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Two lifecycle rules with separate prefix filters each stamp their own rule id and expiry date
    on objects under their prefix only, and an object under neither prefix gets no expiration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcpfx-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=f"payload of {key}".encode())

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [
            {"ID": rid, "Status": "Enabled", "Filter": {"Prefix": prefix},
             "Expiration": {"Days": days}}
            for rid, (prefix, days) in _RULES.items()
        ]},
    )
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    got = {r["ID"]: (r["Filter"].get("Prefix"), r["Expiration"].get("Days")) for r in stored}
    assert got == _RULES, f"GetBucketLifecycleConfiguration returned {got!r}, expected {_RULES!r}"

    budget = max(30.0, min(240.0, (ctx.time_left() or 300.0) - 60.0))
    for key, rule_id in _KEYS.items():
        if rule_id is None:
            continue
        header = _expiration_of(s3, bucket, key, budget)
        match = _HEADER.match(header)
        assert match, f"Expiration header of {key!r} is {header!r}, not expiry-date/rule-id form"
        assert match.group(2) == rule_id, (
            f"{key!r} is stamped by rule {match.group(2)!r}, expected {rule_id!r}"
        )
        last_modified = s3.head_object(Bucket=bucket, Key=key)["LastModified"]
        stamped = datetime.strptime(match.group(1), "%a, %d %b %Y %H:%M:%S GMT").replace(
            tzinfo=timezone.utc)
        want = _expected_expiry(last_modified, _RULES[rule_id][1])
        assert stamped == want, (
            f"{key!r} expires {stamped.isoformat()}, expected {want.isoformat()} "
            f"({_RULES[rule_id][1]} days after {last_modified.isoformat()}, rounded to midnight UTC)"
        )

    outside = s3.head_object(Bucket=bucket, Key="archive/keep.txt")
    assert "Expiration" not in outside, (
        f"an object under neither prefix carries Expiration {outside.get('Expiration')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
