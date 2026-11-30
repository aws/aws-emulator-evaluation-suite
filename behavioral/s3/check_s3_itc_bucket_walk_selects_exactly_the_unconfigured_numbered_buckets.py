"""s3-itc-bucket-walk-selects-exactly-the-unconfigured-numbered-buckets."""

from __future__ import annotations

import time

from behavioral_harness import tags


CHECK = "s3-itc-bucket-walk-selects-exactly-the-unconfigured-numbered-buckets"
GROUP = "itc-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Of three numbered buckets, a ListBuckets walk plus each bucket's Intelligent-Tiering list names
    exactly the two unconfigured ones; a configuration leaking to a sibling bucket names a different set.
    """
    import re

    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-scn-itc-walk-")
    made = {}
    for suffix in ("bucket1", "bucket2", "bucket3", "bucketlogs"):
        name = f"{base}-{suffix}"
        kwargs = {"Bucket": name}
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))
        made[suffix] = name
    _put(s3, made["bucket1"], {
        "Id": "MyIntelligentTieringConfig", "Status": "Enabled",
        "Filter": {"And": {"Prefix": "documents/", "Tags": [{"Key": "department", "Value": "finance"}]}},
        "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"},
                     {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}],
    })

    # ListBuckets can lag a fresh create; poll until all four are visible, then narrow.
    names = _poll(lambda: _bucket_names(s3, base + "-"), lambda got: len(got) >= 4,
                  description=f"ListBuckets shows the four buckets under {base!r}")
    assert sorted(names) == sorted(made.values()), f"the enumeration must find exactly the four buckets; got {names!r}"
    numbered = re.compile(re.escape(base) + r"-bucket[0-9]")
    candidates = sorted(n for n in names if numbered.match(n))
    assert candidates == [made["bucket1"], made["bucket2"], made["bucket3"]], (
        f"the numbered filter must keep bucket1..3 and drop bucketlogs; kept {candidates!r}"
    )
    missing = [b for b in candidates
               if "IntelligentTieringConfigurationList" not in s3.list_bucket_intelligent_tiering_configurations(Bucket=b)]
    assert missing == [made["bucket2"], made["bucket3"]], (
        f"exactly bucket2 and bucket3 have no configuration; the walk named {missing!r}"
    )
    logs_page = _list_page(s3, made["bucketlogs"])
    assert logs_page == {"IsTruncated": False}, (
        f"the excluded sibling is unconfigured too, so its exclusion is the name filter's doing; got {logs_page!r}"
    )


# ===== helpers (self-contained) =====
def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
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


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result); return it, or fail quoting the last result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket_names(s3, prefix: str) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken."""
    names: list[str] = []
    kwargs = {"Prefix": prefix}
    while True:
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names
        kwargs["ContinuationToken"] = token


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
