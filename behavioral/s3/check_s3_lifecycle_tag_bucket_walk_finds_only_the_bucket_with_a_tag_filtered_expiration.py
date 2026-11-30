"""s3-lifecycle-tag-bucket-walk-finds-only-the-bucket-with-a-tag-filtered-expiration."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-tag-bucket-walk-finds-only-the-bucket-with-a-tag-filtered-expiration"
GROUP = "lifecycle-tag-derivation"
SERVICES = ["s3"]

#: Lifecycle configuration is eventually consistent in TWO views that converge separately:
#: GetBucketLifecycleConfiguration can return the new rules while HeadObject still stamps objects
#: from the previous rule set, for up to ~235 s. Every read is therefore polled to its condition
#: within this deadline rather than asserted on first sight.
_PROPAGATION_DEADLINE_S = 600.0

#: The tag filter of the lifecycle rule under test.
_TAG = {"Key": "shouldDelete", "Value": "true"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking four buckets selects only the one whose EXPIRATION rule filters by tag, and its days.
    Decoys are a prefix expiration, a tag-filtered transition, and an unconfigured bucket, which
    alone must refuse the read with NoSuchLifecycleConfiguration.
    """
    s3 = ctx.client("s3")
    prefix = ctx.unique_name("sim2real-scn-lcw-")
    buckets = {
        role: _new_bucket(ctx, s3, f"{prefix}-{role}-")
        for role in ("tagexp", "prefixexp", "tagtrans", "bare")
    }
    configs = {
        "tagexp": [
            {
                "ID": "expire-tagged",
                "Status": "Enabled",
                "Filter": {"Tag": _TAG},
                "Expiration": {"Days": 1},
            }
        ],
        "prefixexp": [
            {
                "ID": "expire-logs",
                "Status": "Enabled",
                "Filter": {"Prefix": "logs/"},
                "Expiration": {"Days": 1},
            }
        ],
        "tagtrans": [
            {
                "ID": "archive-tagged",
                "Status": "Enabled",
                "Filter": {"Tag": _TAG},
                "Transitions": [{"Days": 30, "StorageClass": "GLACIER"}],
            }
        ],
    }
    for role, rules in configs.items():
        _put_rules(s3, buckets[role], rules)
        _await_rules(s3, buckets[role], [r["ID"] for r in rules], f"{role} rules readable")

    listed = _all_bucket_names(s3, prefix)
    assert listed == sorted(buckets.values()), (
        f"ListBuckets scoped to {prefix!r} must return exactly the four buckets created; got {listed!r}"
    )

    answers, unconfigured = [], []
    for name in listed:
        body = _read(s3, name)
        if body.get("_error") == "NoSuchLifecycleConfiguration":
            unconfigured.append(name)
            continue
        for rule in body.get("Rules") or []:
            filt = rule.get("Filter") or {}
            tags = [filt["Tag"]] if filt.get("Tag") else (filt.get("And") or {}).get("Tags") or []
            if (rule.get("Expiration") or {}).get("Days") is not None and tags:
                answers.append((name, tags[0]["Key"], tags[0]["Value"], rule["Expiration"]["Days"]))

    assert unconfigured == [buckets["bare"]], (
        f"exactly the unconfigured bucket must refuse the read NoSuchLifecycleConfiguration; refused: "
        f"{unconfigured!r}"
    )
    assert answers == [(buckets["tagexp"], "shouldDelete", "true", 1)], (
        f"the derivation must select only the tag-filtered EXPIRATION, answering its tag and period; "
        f"it selected {answers!r}"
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


def _all_bucket_names(s3, prefix: str) -> list[str]:
    """Every bucket name starting with `prefix`, following ContinuationToken."""
    names: list[str] = []
    token = None
    while True:
        kwargs = {"Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return sorted(names)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
