"""s3-lifecycle-tag-disabled-rule-stamps-nothing-while-its-enabled-twin-does."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-disabled-rule-stamps-nothing-while-its-enabled-twin-does"
GROUP = "lifecycle-tag-data-plane"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent in TWO views that converge separately:
#: GetBucketLifecycleConfiguration can return the new rules while HeadObject still stamps objects
#: from the previous rule set, for up to ~235 s. Every read is therefore polled to its condition
#: within this deadline rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag filter of the lifecycle rule under test.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Disabled tag rule is stored unchanged but stamps nothing, while its Enabled twin in another
    bucket stamps; an Enabled control rule beside it is the barrier before asserting the absence.
    """
    s3 = ctx.client("s3")
    off_bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    on_bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    control = {
        "ID": "control",
        "Status": "Enabled",
        "Filter": {"Tag": {"Key": "keep", "Value": "no"}},
        "Expiration": {"Days": 2},
    }
    subject = {
        "ID": "subject",
        "Status": "Disabled",
        "Filter": {"Tag": _TAG},
        "Expiration": {"Days": 1},
    }
    _put_rules(s3, off_bucket, [control, subject])
    # A twin bucket rather than an in-place re-enable: an updated configuration can take minutes
    # to reach the object view.
    _put_rules(s3, on_bucket, [dict(subject, Status="Enabled")])
    stored = {
        r["ID"]: r
        for r in _await_rules(s3, off_bucket, ["control", "subject"], "both rules readable")
    }
    assert stored["subject"] == subject, (
        f"the Disabled rule must read back Disabled and otherwise unchanged; read {stored['subject']!r}"
    )
    _await_rules(s3, on_bucket, ["subject"], "the enabled twin is readable")
    for bucket in (off_bucket, on_bucket):
        s3.put_object(Bucket=bucket, Key="subject", Body=b"x", Tagging="shouldDelete=true")
    s3.put_object(Bucket=off_bucket, Key="control", Body=b"x", Tagging="keep=no")

    _await_rule_id(s3, off_bucket, "control", "control")  # the barrier
    on = _await_rule_id(s3, on_bucket, "subject", "subject")  # the twin proves the filter
    assert _parse_expiration(on)[1] == "subject", f"the Enabled twin must stamp: {on!r}"
    off = _expiration(s3, off_bucket, "subject")
    assert off is None, (
        f"a Disabled rule must stamp nothing, while its Enabled twin stamps {on!r}; the object under "
        f"the Disabled rule reports {off!r}"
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


def _expiration(s3, bucket: str, key: str):
    """The x-amz-expiration HeadObject reports for one object, or None when no rule applies."""
    return s3.head_object(Bucket=bucket, Key=key).get("Expiration")


def _await_rule_id(s3, bucket: str, key: str, rule_id: str) -> str:
    """Poll HeadObject until the object's expiration names `rule_id`; return the raw header.

    The object view converges after the configuration read, so absences are judged only after this.
    """
    return _poll(
        lambda: _expiration(s3, bucket, key),
        lambda h: h is not None and _parse_expiration(h)[1] == rule_id,
        description=f"HeadObject {key!r} stamped by rule {rule_id!r}",
    )


def _parse_expiration(header: str):
    """Split `expiry-date="<RFC 1123>", rule-id="<id>"` into (aware datetime, rule id)."""
    import email.utils
    import re

    m = re.fullmatch(r'expiry-date="([^"]+)", rule-id="([^"]*)"', header)
    assert m, f'x-amz-expiration must read expiry-date="...", rule-id="..."; got {header!r}'
    return email.utils.parsedate_to_datetime(m.group(1)), m.group(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
