"""s3-lifecycle-tag-duplicate-rule-ids-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "s3-lifecycle-tag-duplicate-rule-ids-rejected"
GROUP = "lifecycle-tag-rejected"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent on real AWS, in TWO views that converge
#: separately: GetBucketLifecycleConfiguration can already return the new rules while HeadObject
#: still stamps objects from the previous rule set. Measured in one account, run to run: the object
#: view caught up with a put in 0 s, 10 s, and 235 s, and once kept naming a replaced rule for over
#: 180 s. Every read is therefore polled to its condition within this deadline, sized for that tail,
#: rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: A tag filter matching objects tagged shouldDelete=true.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two rules sharing one ID are refused InvalidArgument with the exact message.

    The refusal disturbs neither the stored configuration nor the tag rule's live expiration
    stamping on an object that already carries the matching tag.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")

    # Positive control first, so the refusal below is judged against a bucket that demonstrably
    # accepts the neighbouring valid document — and so "effect absent" has a state to compare to.
    control = [
        {"ID": "tag-rule", "Status": "Enabled", "Filter": {"Tag": _TAG}, "Expiration": {"Days": 1}},
        {
            "ID": "prefix-rule",
            "Status": "Enabled",
            "Filter": {"Prefix": "a/"},
            "Expiration": {"Days": 2},
        },
    ]
    _put_rules(s3, bucket, control)
    before = _await_rules(s3, bucket, [r["ID"] for r in control], "the control rules are readable")
    assert before == sorted(control, key=lambda r: r["ID"]), (
        f"the control document must be accepted and read back unchanged; read {before!r}"
    )

    # The tag rule is live, not merely stored: tag an object and wait for the independent
    # HeadObject view to attribute its expiration to "tag-rule".
    key = "tagged"
    s3.put_object(Bucket=bucket, Key=key, Body=b"x", Tagging="shouldDelete=true")
    stamp_before = _await_expiration(
        s3, bucket, key, "tag-rule", "the tag rule stamps the tagged object's expiration"
    )

    # Break exactly one thing.
    broken = [
        {"ID": "same", "Status": "Enabled", "Filter": {"Tag": _TAG}, "Expiration": {"Days": 1}},
        {"ID": "same", "Status": "Enabled", "Filter": {"Prefix": "a/"}, "Expiration": {"Days": 2}},
    ]
    got = _error(lambda: _put_rules(s3, bucket, broken))
    assert got == (
        "InvalidArgument",
        "Rule ID must be unique. Found same ID for more than one rule",
    ), (f"two rules with one ID must be refused InvalidArgument with that exact message; got {got!r}")
    after = sorted(_read(s3, bucket).get("Rules") or [], key=lambda r: r["ID"])
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; it was {before!r} and is "
        f"now {after!r}"
    )

    # And the live enforcement view, not just the document, is untouched: three consecutive reads
    # of the tagged object's expiration still name "tag-rule" (a freeze detector, no timing guess).
    for _ in range(3):
        stamp_after = s3.head_object(Bucket=bucket, Key=key).get("Expiration")
        assert stamp_after == stamp_before, (
            "the refused put must leave the tag rule's live expiration stamping untouched; it was "
            f"{stamp_before!r} and is now {stamp_after!r}"
        )


def _poll(
    probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=2.0, description="condition"
):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A fresh bucket under ctx.unique_name, its cleanup registered before anything lands in it."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because it is the one region that REFUSES an explicit
    # LocationConstraint; every other region requires it. The check runs in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
            ]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put_rules(s3, bucket: str, rules: list[dict], **kwargs) -> dict:
    """PutBucketLifecycleConfiguration with exactly `rules`; returns the response minus metadata."""
    resp = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": rules}, **kwargs
    )
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _read(s3, bucket: str) -> dict:
    """The GetBucketLifecycleConfiguration body minus metadata, or {"_error": <code>} on a refusal.

    Returned rather than raised so a poll can wait THROUGH NoSuchLifecycleConfiguration while a fresh
    put propagates, and so a caller can assert the refusal code exactly.
    """
    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return {"_error": exc.response["Error"]["Code"]}
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _await_rules(s3, bucket: str, want_ids: list[str], description: str) -> list[dict]:
    """Poll until the stored rule set has exactly `want_ids` (sorted); return the rules sorted by ID."""
    body = _poll(
        lambda: _read(s3, bucket),
        lambda b: sorted(r.get("ID") for r in b.get("Rules") or []) == sorted(want_ids),
        description=description,
    )
    return sorted(body["Rules"], key=lambda r: r["ID"])


def _await_expiration(s3, bucket: str, key: str, rule_id: str, description: str) -> str:
    """Poll HeadObject until its Expiration header names `rule_id`; return that header verbatim."""
    return _poll(
        lambda: s3.head_object(Bucket=bucket, Key=key).get("Expiration"),
        lambda exp: exp is not None and f'rule-id="{rule_id}"' in exp,
        description=description,
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
