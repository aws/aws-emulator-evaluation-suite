"""s3-lifecycle-tag-retagging-an-object-moves-it-into-and-out-of-the-rule."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-retagging-an-object-moves-it-into-and-out-of-the-rule"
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
    """The tag rule follows an object's current tags: tagging after upload stamps it, and untagging
    removes the stamp, while a control object tagged at upload stays stamped.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-lct-")
    _put_rules(
        s3,
        bucket,
        [
            {
                "ID": "expire-tagged",
                "Status": "Enabled",
                "Filter": {"Tag": _TAG},
                "Expiration": {"Days": 1},
            }
        ],
    )
    _await_rules(s3, bucket, ["expire-tagged"], "the tag rule is readable")
    s3.put_object(Bucket=bucket, Key="control", Body=b"x", Tagging="shouldDelete=true")
    s3.put_object(Bucket=bucket, Key="moved", Body=b"x")
    _await_rule_id(s3, bucket, "control", "expire-tagged")

    before = _expiration(s3, bucket, "moved")
    assert before is None, f"the untagged upload must carry no expiration yet; got {before!r}"

    s3.put_object_tagging(Bucket=bucket, Key="moved", Tagging={"TagSet": [_TAG]})
    gained = _await_rule_id(s3, bucket, "moved", "expire-tagged")
    assert _parse_expiration(gained)[1] == "expire-tagged", f"unexpected header {gained!r}"

    s3.delete_object_tagging(Bucket=bucket, Key="moved")
    lost = _poll(
        lambda: _expiration(s3, bucket, "moved"),
        lambda h: h is None,
        description="the untagged object loses its expiration",
    )
    assert lost is None, (
        f"after DeleteObjectTagging the object must carry no expiration; got {lost!r}"
    )
    still = _expiration(s3, bucket, "control")
    assert still is not None and _parse_expiration(still)[1] == "expire-tagged", (
        f"the control object's stamp must be unaffected by retagging another object; got {still!r}"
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
