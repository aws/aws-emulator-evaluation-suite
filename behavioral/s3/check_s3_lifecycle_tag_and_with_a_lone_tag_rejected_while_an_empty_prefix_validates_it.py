"""s3-lifecycle-tag-and-with-a-lone-tag-rejected-while-an-empty-prefix-validates-it."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-and-with-a-lone-tag-rejected-while-an-empty-prefix-validates-it"
GROUP = "lifecycle-tag-rejected"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent on real AWS, in TWO views that converge
#: separately: GetBucketLifecycleConfiguration can already return the new rules while HeadObject
#: still stamps objects from the previous rule set. Measured in one account, run to run: the object
#: view caught up with a put in 0 s, 10 s, and 235 s, and once kept naming a replaced rule for over
#: 180 s. Every read is therefore polled to its condition within this deadline, sized for that tail,
#: rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag filter the lifecycle rule is scoped by.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """And holding a single tag and nothing else is MalformedXML; the same tag beside an empty Prefix is accepted.

    And is a conjunction requiring at least two predicates, and an empty `Prefix` still counts as one
    — the shape CloudFormation writes for a one-tag `TagFilters`, so a rejecting emulator breaks every CFN tag rule.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")

    lone = {
        "ID": "lone",
        "Status": "Enabled",
        "Filter": {"And": {"Tags": [_TAG]}},
        "Expiration": {"Days": 1},
    }
    code = _error_code(lambda: _put_rules(s3, bucket, [lone]))
    assert code == "MalformedXML", (
        f"And with a single tag and no other predicate must be refused MalformedXML; got {code!r}"
    )
    body = _read(s3, bucket)
    assert body == {"_error": "NoSuchLifecycleConfiguration"}, (
        f"the refused put must have stored nothing; the bucket reads {body!r}"
    )

    # Positive control: one extra predicate — an EMPTY prefix — makes the conjunction valid.
    valid = {
        "ID": "lone-with-prefix",
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": "", "Tags": [_TAG]}},
        "Expiration": {"Days": 1},
    }
    _put_rules(s3, bucket, [valid])
    stored = _await_rules(s3, bucket, ["lone-with-prefix"], "the empty-prefix And rule is readable")
    assert stored == [valid], (
        f"And{{Prefix:'', Tags:[one]}} must be accepted and read back with the empty Prefix kept; "
        f"read {stored!r}"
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
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        ]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    s3.delete_bucket(Bucket=bucket)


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
    from botocore.exceptions import ClientError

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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
