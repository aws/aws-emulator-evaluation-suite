"""s3-lifecycle-tag-put-replaces-rather-than-merges-the-rule-set."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-put-replaces-rather-than-merges-the-rule-set"
GROUP = "lifecycle-tag-round-trip"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent on real AWS, in TWO views that converge
#: separately: GetBucketLifecycleConfiguration can already return the new rules while HeadObject
#: still stamps objects from the previous rule set. Measured in one account, run to run: the object
#: view caught up with a put in 0 s, 10 s, and 235 s, and once kept naming a replaced rule for over
#: 180 s. Every read is therefore polled to its condition within this deadline, sized for that tail,
#: rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag rule's filter.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second PutBucketLifecycleConfiguration replaces the whole rule set: only the prefix rule
    remains, and the object the dropped tag rule had stamped loses its x-amz-expiration header."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    tag_rule = {
        "ID": "tag-rule",
        "Status": "Enabled",
        "Filter": {"Tag": _TAG},
        "Expiration": {"Days": 1},
    }
    prefix_rule = {
        "ID": "prefix-rule",
        "Status": "Enabled",
        "Filter": {"Prefix": "logs/"},
        "Expiration": {"Days": 7},
    }
    _put_rules(s3, bucket, [tag_rule, prefix_rule])
    _await_rules(s3, bucket, ["prefix-rule", "tag-rule"], "both rules readable")
    s3.put_object(Bucket=bucket, Key="tagged", Body=b"x", Tagging="shouldDelete=true")
    s3.put_object(Bucket=bucket, Key="logs/a", Body=b"x")
    _await_rule_id(s3, bucket, "tagged", "tag-rule")

    _put_rules(s3, bucket, [prefix_rule])
    stored = _await_rules(s3, bucket, ["prefix-rule"], "the replacement holds only the prefix rule")
    assert stored == [prefix_rule], (
        f"the second put must REPLACE the document, leaving only {prefix_rule!r}; read {stored!r}"
    )
    _await_rule_id(s3, bucket, "logs/a", "prefix-rule")  # the surviving rule is live
    lost = _poll(
        lambda: _expiration(s3, bucket, "tagged"),
        lambda h: h is None,
        description="the removed tag rule stops stamping its object",
    )
    assert lost is None, f"the replaced-away tag rule must no longer stamp its object; got {lost!r}"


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
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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


def _expiration(s3, bucket: str, key: str):
    """The x-amz-expiration HeadObject reports for one object, or None when no rule applies."""
    return s3.head_object(Bucket=bucket, Key=key).get("Expiration")


def _await_rule_id(s3, bucket: str, key: str, rule_id: str) -> str:
    """Poll HeadObject until the object's expiration names `rule_id`; return the raw header.

    The data plane converges after the control-plane read does, so a positive control waits here and
    only then may an absence elsewhere in the bucket be asserted.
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
