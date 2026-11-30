"""s3-lifecycle-tag-transition-default-minimum-object-size-rejects-an-undefined-value."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-transition-default-minimum-object-size-rejects-an-undefined-value"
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

#: Not one of the enum's two members (RF-X8 needs a value fixed to build the exact message from).
_INVALID_SIZE = "nonexistent_storage_class"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TransitionDefaultMinimumObjectSize value outside the enum is refused, the prior value intact.

    The setting travels as a request header beside the XML body, so a validator that only checks
    the rule document can accept a value the enum does not define.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    rule = {
        "ID": "expire-tagged",
        "Status": "Enabled",
        "Filter": {"Tag": _TAG},
        "Expiration": {"Days": 1},
    }

    # Positive control first, so the refusal below is judged against a bucket that demonstrably
    # accepts the neighbouring valid header value.
    control = _put_rules(
        s3, bucket, [rule], TransitionDefaultMinimumObjectSize="varies_by_storage_class"
    )
    assert control.get("TransitionDefaultMinimumObjectSize") == "varies_by_storage_class", (
        f"a recognised varies_by_storage_class put must be echoed; got {control!r}"
    )
    before = _poll(
        lambda: _read(s3, bucket),
        lambda b: b.get("TransitionDefaultMinimumObjectSize") == "varies_by_storage_class",
        description="the control value is readable",
    )

    # Break exactly one thing: a value the enum does not define.
    error = _error(
        lambda: _put_rules(s3, bucket, [rule], TransitionDefaultMinimumObjectSize=_INVALID_SIZE)
    )
    got = (error.get("Code"), error.get("Message"))
    want = ("InvalidRequest", f"Invalid TransitionDefaultMinimumObjectSize found: {_INVALID_SIZE}")
    assert got == want, (
        f"an undefined TransitionDefaultMinimumObjectSize must be refused with code and message "
        f"{want!r}; got {got!r}"
    )
    after = _read(s3, bucket)
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; it was {before!r} and is "
        f"now {after!r}"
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
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    from botocore.exceptions import ClientError

    try:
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
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return {"_error": exc.response["Error"]["Code"]}
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> dict:
    """The {"Code", "Message"} fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
