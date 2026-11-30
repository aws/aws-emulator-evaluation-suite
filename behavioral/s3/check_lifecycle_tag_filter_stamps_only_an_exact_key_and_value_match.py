"""lifecycle-tag-filter-stamps-only-an-exact-key-and-value-match."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-tag-filter-stamps-only-an-exact-key-and-value-match"
GROUP = "lifecycle"
SERVICES = ["s3"]

_RULE = "retire-archived"
_RULE_ID = re.compile(r'rule-id="([^"]*)"')

# Object key -> its tag set, URL-encoded as PutObject's Tagging takes it.
_OBJECTS = {
    "exact": "Stage=Archive",
    "key-lowercase": "stage=Archive",
    "value-lowercase": "Stage=archive",
    "value-longer": "Stage=Archived",
    "value-shorter": "Stage=Arch",
}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rule_of(s3, bucket: str, key: str):
    """The rule id HeadObject's x-amz-expiration names for ``key``, or None when none applies."""
    header = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
    if header is None:
        return None
    m = _RULE_ID.search(header)
    assert m, f"x-amz-expiration should carry a rule-id; got {header!r}"
    return m.group(1)


def _await_rule(ctx, s3, bucket: str, key: str) -> None:
    """Poll HeadObject until ``key`` is stamped by the rule; fail quoting the last answer."""
    deadline = time.monotonic() + max(30.0, min(180.0, _time_left(ctx) - 60.0))
    while True:
        seen = _rule_of(s3, bucket, key)
        if seen == _RULE:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} was never stamped by {_RULE!r}; last rule id {seen!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A lifecycle Tag filter applies only to objects whose tag matches its key and value exactly,
    letter case included: a differently cased key or value, or a longer or shorter value, misses.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lctx-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={
            "Rules": [
                {
                    "ID": _RULE,
                    "Status": "Enabled",
                    "Filter": {"Tag": {"Key": "Stage", "Value": "Archive"}},
                    "Expiration": {"Days": 30},
                }
            ]
        },
    )
    for key, tagging in _OBJECTS.items():
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode(), Tagging=tagging)

    _await_rule(ctx, s3, bucket, "exact")
    stamped = {key: _rule_of(s3, bucket, key) for key in _OBJECTS}
    assert stamped == {
        "exact": _RULE,
        "key-lowercase": None,
        "value-lowercase": None,
        "value-longer": None,
        "value-shorter": None,
    }, f"only the object tagged exactly Stage=Archive should be stamped; HeadObject read {stamped!r}"

    tag_sets = {
        key: s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"] for key in ("key-lowercase", "value-lowercase")
    }
    assert tag_sets == {
        "key-lowercase": [{"Key": "stage", "Value": "Archive"}],
        "value-lowercase": [{"Key": "Stage", "Value": "archive"}],
    }, f"each object keeps the tag case it was written with; read {tag_sets!r}"

    # Retagging the near miss to the exact tag brings it under the rule.
    s3.put_object_tagging(
        Bucket=bucket, Key="key-lowercase", Tagging={"TagSet": [{"Key": "Stage", "Value": "Archive"}]}
    )
    _await_rule(ctx, s3, bucket, "key-lowercase")
    unchanged = _rule_of(s3, bucket, "value-lowercase")
    assert unchanged is None, f"the untouched near miss must stay unstamped; it names {unchanged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
