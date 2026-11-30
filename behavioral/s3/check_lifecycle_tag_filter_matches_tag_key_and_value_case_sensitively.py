"""lifecycle-tag-filter-matches-tag-key-and-value-case-sensitively."""
from __future__ import annotations

import re
import time
from urllib.parse import unquote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-tag-filter-matches-tag-key-and-value-case-sensitively"
GROUP = "lifecycle-filters"
SERVICES = ["s3"]

_RULE = "archive-stage-only"
_HEADER = re.compile(r'expiry-date="([^"]+)", rule-id="([^"]*)"')

# Each object carries one tag; only the first spells the filter's key and value exactly.
_OBJECTS = {
    "exact.bin": "Stage=Archive",
    "key-lower.bin": "stage=Archive",
    "value-lower.bin": "Stage=archive",
    "value-longer.bin": "Stage=Archived",
}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _bucket(ctx, s3):
    """A fresh, tagged bucket whose versions and itself are removed at cleanup."""
    name = ctx.unique_name("sim2real-lctag-")
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop(s3, name))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "lifecycle-tag-case"}]}
    )
    return name


def _drop(s3, name):
    """Delete each object in ``name`` and then the bucket; an absent bucket is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rule_of(s3, bucket, key):
    """The rule id HeadObject's x-amz-expiration names for ``key``, or None with no header."""
    header = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if header is None:
        return None
    m = _HEADER.fullmatch(header)
    assert m, f"x-amz-expiration is not expiry-date=..., rule-id=...: {header!r}"
    return unquote(m.group(2))


def _stamped(ctx, s3, bucket, key):
    """Poll until ``key`` carries the rule's expiration: the configuration has taken effect."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        rule = _rule_of(s3, bucket, key)
        if rule == _RULE:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{key} never carried the tag rule's expiration; last {rule!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle Tag filter matches an object tag only when key and value are equal exactly:
    a key or value differing in case, or a longer value, leaves the object outside the rule.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={
            "Rules": [
                {
                    "ID": _RULE,
                    "Status": "Enabled",
                    "Filter": {"Tag": {"Key": "Stage", "Value": "Archive"}},
                    "Expiration": {"Days": 3},
                }
            ]
        },
    )
    for key, tagging in _OBJECTS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=b"lifecycle payload", Tagging=tagging)

    stored = {
        k: s3.get_object_tagging(Bucket=bucket, Key=k)["TagSet"] for k in _OBJECTS
    }
    assert stored["key-lower.bin"] == [{"Key": "stage", "Value": "Archive"}], (
        f"the lower-case key was stored as {stored['key-lower.bin']!r}"
    )
    assert stored["value-lower.bin"] == [{"Key": "Stage", "Value": "archive"}], (
        f"the lower-case value was stored as {stored['value-lower.bin']!r}"
    )

    _stamped(ctx, s3, bucket, "exact.bin")
    rules = {k: _rule_of(s3, bucket, k) for k in _OBJECTS}
    assert rules == {
        "exact.bin": _RULE,
        "key-lower.bin": None,
        "value-lower.bin": None,
        "value-longer.bin": None,
    }, f"only the exactly tagged object may fall under the rule; HeadObject named {rules!r}"

    via_get = s3.get_object(Bucket=bucket, Key="value-lower.bin").get("Expiration")
    assert via_get is None, f"GetObject stamped the case-mismatched object: {via_get!r}"

    s3.put_object_tagging(
        Bucket=bucket, Key="value-lower.bin",
        Tagging={"TagSet": [{"Key": "Stage", "Value": "Archive"}]},
    )
    _stamped(ctx, s3, bucket, "value-lower.bin")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
