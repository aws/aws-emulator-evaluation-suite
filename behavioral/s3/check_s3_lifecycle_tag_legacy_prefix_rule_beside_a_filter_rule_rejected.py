"""s3-lifecycle-tag-legacy-prefix-rule-beside-a-filter-rule-rejected."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-legacy-prefix-rule-beside-a-filter-rule-rejected"
GROUP = "lifecycle-tag-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_MIXED_MSG = 'Filter element can only be used in Lifecycle V2.'

#: Lifecycle configuration is eventually consistent and can take minutes to converge, so every
#: read is polled to its condition within this deadline rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle document mixing a top-level-Prefix (V1) rule with a Filter (V2) rule is refused
    InvalidRequest and leaves the stored rules intact; each kind alone is accepted and reads back.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    legacy = {"ID": "legacy", "Status": "Enabled", "Prefix": "old/", "Expiration": {"Days": 4}}
    modern = {
        "ID": "modern",
        "Status": "Enabled",
        "Filter": {"Tag": _TAG},
        "Expiration": {"Days": 1},
    }

    # Control 1: the V1 document alone round-trips, with no Filter invented.
    _put_rules(s3, bucket, [legacy])
    stored = _await_rules(s3, bucket, ["legacy"], "the legacy rule is readable")
    assert stored == [legacy], (
        f"a legacy rule must read back with its top-level Prefix and no Filter; read {stored!r}"
    )

    # Control 2: the V2 tag rule alone replaces it.
    _put_rules(s3, bucket, [modern])
    stored = _await_rules(s3, bucket, ["modern"], "the tag rule replaced the legacy one")
    assert stored == [modern], f"the Filter-only document must read back unchanged; read {stored!r}"

    code, message = _error(lambda: _put_rules(s3, bucket, [legacy, modern]))
    assert code == "InvalidRequest", (
        f"a document mixing a top-level-Prefix rule and a Filter rule must be refused "
        f"InvalidRequest; got {code!r}"
    )
    assert message == _MIXED_MSG, (
        f"the InvalidRequest refusal must carry the exact message {_MIXED_MSG!r}; "
        f"got {message!r}"
    )
    # Polled: reads are not monotonic on real AWS, so one read can still return the legacy document
    # this bucket held two puts ago. An emulator that STORED the mixture never converges here.
    after = _poll(
        lambda: sorted(_read(s3, bucket).get("Rules") or [], key=lambda r: r["ID"]),
        lambda rules: rules == [modern],
        description="the stored configuration settles on the tag rule alone",
    )
    assert after == [modern], (
        f"the refused mixture must leave the stored tag rule untouched; it reads {after!r}"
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
    # us-east-1 refuses an explicit LocationConstraint; every other region requires it.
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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
