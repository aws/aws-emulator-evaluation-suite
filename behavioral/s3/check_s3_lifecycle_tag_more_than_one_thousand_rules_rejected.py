"""s3-lifecycle-tag-more-than-one-thousand-rules-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-more-than-one-thousand-rules-rejected"
GROUP = "lifecycle-tag-rejected"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent in TWO views that converge separately:
#: GetBucketLifecycleConfiguration can return the new rules while HeadObject still stamps objects
#: from the previous rule set, for up to ~235 s. Every read is therefore polled to its condition
#: within this deadline rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag filter of the lifecycle rule under test.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """1001 lifecycle rules are refused MalformedXML; 1000 are accepted and read back in full.
    The refused put leaves the stored configuration untouched.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")

    # Positive control first, so the refusal below is judged against a bucket that demonstrably
    # accepts the neighbouring valid document — and so "effect absent" has a state to compare to.
    control = [
        {
            "ID": "expire-tagged",
            "Status": "Enabled",
            "Filter": {"Tag": _TAG},
            "Expiration": {"Days": 1},
        }
    ] + [
        {
            "ID": f"p{i:04d}",
            "Status": "Enabled",
            "Filter": {"Prefix": f"p{i:04d}/"},
            "Expiration": {"Days": 1},
        }
        for i in range(999)
    ]
    _put_rules(s3, bucket, control)
    before = _await_rules(s3, bucket, [r["ID"] for r in control], "the control rules are readable")
    assert before == sorted(control, key=lambda r: r["ID"]), (
        f"the control document must be accepted and read back unchanged; read {before!r}"
    )

    # Break exactly one thing.
    broken = [
        {
            "ID": "expire-tagged",
            "Status": "Enabled",
            "Filter": {"Tag": _TAG},
            "Expiration": {"Days": 1},
        }
    ] + [
        {
            "ID": f"p{i:04d}",
            "Status": "Enabled",
            "Filter": {"Prefix": f"p{i:04d}/"},
            "Expiration": {"Days": 1},
        }
        for i in range(1000)
    ]
    code, message = _rejection(lambda: _put_rules(s3, bucket, broken))
    assert code == "MalformedXML", (
        f"a 1001-rule configuration must be refused MalformedXML; got {code!r}"
    )
    assert message == "The XML you provided was not well-formed or did not validate against our published schema", (
        f"MalformedXML must carry S3's own message; got {message!r}"
    )
    after = sorted(_read(s3, bucket).get("Rules") or [], key=lambda r: r["ID"])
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
    return bucket


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failure raises."""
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _put_rules(s3, bucket: str, rules: list[dict], **kwargs) -> dict:
    """PutBucketLifecycleConfiguration with exactly `rules`; returns the response minus metadata."""
    resp = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": rules}, **kwargs
    )
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _read(s3, bucket: str) -> dict:
    """The GetBucketLifecycleConfiguration body minus metadata, or {"_error": <code>} on a refusal.

    Returned rather than raised so a poll can wait through NoSuchLifecycleConfiguration.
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
