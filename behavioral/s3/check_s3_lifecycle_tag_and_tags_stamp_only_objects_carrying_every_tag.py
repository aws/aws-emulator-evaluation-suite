"""s3-lifecycle-tag-and-tags-stamp-only-objects-carrying-every-tag."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-and-tags-stamp-only-objects-carrying-every-tag"
GROUP = "lifecycle-tag-data-plane"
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


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An And.Tags filter is a conjunction: only an object carrying EVERY listed tag is stamped.

    Objects with both tags, only one, or both but outside the prefix probe the conjunction and
    the And's Prefix together, catching an emulator that treats the tags as a disjunction or skips the Prefix.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    team = {"Key": "team", "Value": "orders"}
    _put_rules(
        s3,
        bucket,
        [
            {
                "ID": "both-tags",
                "Status": "Enabled",
                "Filter": {"And": {"Prefix": "in/", "Tags": [_TAG, team]}},
                "Expiration": {"Days": 2},
            }
        ],
    )
    _await_rules(s3, bucket, ["both-tags"], "the And rule is readable")

    objects = {
        "in/both": "shouldDelete=true&team=orders",
        "in/first-only": "shouldDelete=true",
        "in/second-only": "team=orders",
        "out/both": "shouldDelete=true&team=orders",
    }
    for key, tagging in objects.items():
        s3.put_object(Bucket=bucket, Key=key, Body=b"x", Tagging=tagging)

    _await_rule_id(s3, bucket, "in/both", "both-tags")
    rule_of = {}
    for key in objects:
        header = _expiration(s3, bucket, key)
        rule_of[key] = _parse_expiration(header)[1] if header else None
    assert rule_of == {
        "in/both": "both-tags",
        "in/first-only": None,
        "in/second-only": None,
        "out/both": None,
    }, f"only the object under the prefix carrying BOTH tags may be stamped; got {rule_of!r}"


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
