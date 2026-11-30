"""s3-lifecycle-tag-expiry-date-is-upload-day-plus-days-rounded-to-the-next-utc-midnight."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-expiry-date-is-upload-day-plus-days-rounded-to-the-next-utc-midnight"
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
    """x-amz-expiration's expiry-date is LastModified + Days, rounded UP to the next 00:00 UTC.
    Two tag rules (1 and 4 days) each stamp their own object with their own rule-id and date.
    """
    import datetime as dt

    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    periods = {
        "one-day": ({"Key": "shouldDelete", "Value": "true"}, 1),
        "four-day": ({"Key": "retention", "Value": "short"}, 4),
    }
    _put_rules(
        s3,
        bucket,
        [
            {"ID": rid, "Status": "Enabled", "Filter": {"Tag": tag}, "Expiration": {"Days": days}}
            for rid, (tag, days) in periods.items()
        ],
    )
    _await_rules(s3, bucket, list(periods), "both period rules are readable")

    for rid, (tag, _days) in periods.items():
        s3.put_object(Bucket=bucket, Key=rid, Body=b"x", Tagging=f"{tag['Key']}={tag['Value']}")

    for rid, (_tag, days) in periods.items():
        header = _await_rule_id(s3, bucket, rid, rid)
        expiry, named = _parse_expiration(header)
        assert named == rid, f"object {rid!r} must be stamped by its own rule; header {header!r}"
        modified = s3.head_object(Bucket=bucket, Key=rid)["LastModified"].astimezone(
            dt.timezone.utc
        )
        due = modified + dt.timedelta(days=days)
        want = dt.datetime(due.year, due.month, due.day, tzinfo=dt.timezone.utc) + dt.timedelta(
            days=1
        )
        assert expiry == want, (
            f"rule {rid!r} ({days} day(s)) on an object last modified {modified.isoformat()} must expire "
            f"at {want.isoformat()} (LastModified + Days, rounded up to the next UTC midnight); the "
            f"header says {expiry.isoformat()} ({header!r})"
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
