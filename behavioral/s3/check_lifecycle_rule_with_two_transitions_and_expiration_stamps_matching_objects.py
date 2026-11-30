"""lifecycle-rule-with-two-transitions-and-expiration-stamps-matching-objects."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-rule-with-two-transitions-and-expiration-stamps-matching-objects"
GROUP = "lifecycle"
SERVICES = ["s3"]

_RULE_ID = "tier-then-expire"
_EXPIRE_DAYS = 365
_HEADER = re.compile(r'^expiry-date="([^"]+)", rule-id="([^"]+)"$')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _expected_expiry(last_modified: dt.datetime) -> dt.datetime:
    """Creation time plus the rule's days, rounded up to the next midnight UTC."""
    due = last_modified.astimezone(dt.timezone.utc) + dt.timedelta(days=_EXPIRE_DAYS)
    return dt.datetime.combine(due.date() + dt.timedelta(days=1), dt.time(0), tzinfo=dt.timezone.utc)


def _deadline(ctx) -> float:
    """A monotonic deadline under the remaining budget, never below a 15 s floor."""
    left = ctx.time_left()
    return time.monotonic() + max(15.0, min(120.0, (left if left is not None else 120.0) - 20.0))


def _rule_summary(rules: list[dict]) -> tuple:
    """(ids, sorted transitions, expiration) of the stored rules, the parts the rule asserts."""
    if len(rules) != 1:
        return ([r.get("ID") for r in rules], None, None)
    rule = rules[0]
    transitions = sorted((t.get("Days"), t.get("StorageClass")) for t in rule.get("Transitions", []))
    return ([rule.get("ID")], transitions, rule.get("Expiration"))


def _poll_rules(ctx, s3, bucket: str, want: tuple) -> None:
    """GetBucketLifecycleConfiguration until it reads ``want``; fails only at the deadline."""
    deadline = _deadline(ctx)
    while True:
        try:
            got = _rule_summary(s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            got = None
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the stored lifecycle rule reads {got!r}, expected {want!r}")
        time.sleep(2)


def _poll_heads(ctx, s3, bucket: str, in_scope: str, out_of_scope: str) -> tuple[dict, dict]:
    """HeadObject on both keys in one pass until the in-scope one carries Expiration."""
    deadline = _deadline(ctx)
    while True:
        inside = s3.head_object(Bucket=bucket, Key=in_scope)
        outside = s3.head_object(Bucket=bucket, Key=out_of_scope)
        if inside.get("Expiration"):
            return inside, outside
        if time.monotonic() > deadline:
            raise AssertionError(f"HeadObject on {in_scope!r} never carried an Expiration header: {inside!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """One lifecycle rule holds two transitions to different storage classes plus an expiration;
    an object under its prefix is stamped with that rule's expiry date, and one outside it is not.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lc-tier-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={
            "Rules": [
                {
                    "ID": _RULE_ID,
                    "Status": "Enabled",
                    "Filter": {"Prefix": "logs/"},
                    "Transitions": [
                        {"Days": 30, "StorageClass": "STANDARD_IA"},
                        {"Days": 90, "StorageClass": "GLACIER"},
                    ],
                    "Expiration": {"Days": _EXPIRE_DAYS},
                }
            ]
        },
    )

    _poll_rules(
        ctx,
        s3,
        bucket,
        ([_RULE_ID], [(30, "STANDARD_IA"), (90, "GLACIER")], {"Days": _EXPIRE_DAYS}),
    )

    s3.put_object(Bucket=bucket, Key="logs/app.log", Body=b"in scope\n")
    s3.put_object(Bucket=bucket, Key="data/app.log", Body=b"out of scope\n")

    head, other = _poll_heads(ctx, s3, bucket, "logs/app.log", "data/app.log")
    # Read in the same pass that found the in-scope stamp, so the prefix alone decides.
    assert "Expiration" not in other, (
        f"an object outside the rule's prefix carries Expiration {other.get('Expiration')!r}"
    )
    match = _HEADER.match(head["Expiration"])
    assert match, f"Expiration header {head['Expiration']!r} does not have the documented shape"
    expiry = dt.datetime.strptime(match.group(1), "%a, %d %b %Y %H:%M:%S GMT").replace(
        tzinfo=dt.timezone.utc
    )
    want = _expected_expiry(head["LastModified"])
    assert (expiry, match.group(2)) == (want, _RULE_ID), (
        f"logs/app.log expires {expiry.isoformat()} under {match.group(2)!r}; "
        f"expected {want.isoformat()} under {_RULE_ID!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
