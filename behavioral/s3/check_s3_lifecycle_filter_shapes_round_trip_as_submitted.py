"""s3-lifecycle-filter-shapes-round-trip-as-submitted."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lifecycle-filter-shapes-round-trip-as-submitted"
GROUP = "lifecycle"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketLifecycleConfiguration returns each rule's Filter in the shape it was submitted
    (Filter.Prefix stays Filter.Prefix, Filter.And keeps its Tags list) and adds no key the rule did not
    carry, such as an Expiration or Transitions."""
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-scn-lifecycle-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))

    submitted = [
        {
            "ID": "reports-to-glacier",
            "Status": "Enabled",
            "Filter": {"Prefix": "reports/"},
            "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}],
        },
        {
            "ID": "tagged-archive-expiry",
            "Status": "Enabled",
            "Filter": {
                "And": {
                    "Prefix": "archive/",
                    "Tags": [{"Key": "ReportType", "Value": "analysis"}],
                }
            },
            "Expiration": {"Days": 365},
        },
    ]
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": submitted}
    )

    # PutBucketLifecycleConfiguration is eventually consistent: the first GET can still raise
    # NoSuchLifecycleConfiguration. Poll to the expected CARDINALITY before touching any rule, so an
    # emulator that stored nothing cannot pass by making the loop below iterate zero times.
    rules = _poll_until(
        lambda: _get_rules(s3, bucket),
        lambda r: len(r) == len(submitted),
        timeout_s=60.0,
        interval_s=2.0,
        description=f"{bucket} reports {len(submitted)} lifecycle rules",
    )
    by_id = {r["ID"]: r for r in rules}
    assert sorted(by_id) == ["reports-to-glacier", "tagged-archive-expiry"], (
        f"expected both submitted rule IDs back, got {sorted(by_id)!r}"
    )

    # --- rule 1: a Filter.Prefix stays a Filter.Prefix, and gains no deprecated top-level Prefix.
    got = by_id["reports-to-glacier"]
    assert got["Filter"] == {"Prefix": "reports/"}, (
        f"rule submitted with Filter={{'Prefix': 'reports/'}} came back as "
        f"{got.get('Filter')!r} -- the filter shape was not preserved"
    )
    assert "Prefix" not in got, (
        f"rule came back carrying a legacy top-level Prefix={got.get('Prefix')!r}; it was submitted "
        f"in the v2 Filter form and S3 does not add the v1 key"
    )
    transitions = got.get("Transitions") or []
    assert transitions == [{"Days": 90, "StorageClass": "GLACIER"}], (
        f"the GLACIER transition did not round-trip: {transitions!r}"
    )
    assert "Expiration" not in got, (
        f"rule declared no Expiration but GetBucketLifecycleConfiguration returned "
        f"{got.get('Expiration')!r} -- an omission was filled in, which changes when objects die"
    )

    # --- rule 2: a Filter.And stays an And, with Tags still a LIST of maps (emulators flatten).
    got2 = by_id["tagged-archive-expiry"]
    and_block = (got2.get("Filter") or {}).get("And")
    assert isinstance(and_block, dict), (
        f"rule submitted with Filter.And came back with Filter={got2.get('Filter')!r} -- the "
        f"composite filter was rewritten"
    )
    assert and_block.get("Prefix") == "archive/", (
        f"Filter.And.Prefix is {and_block.get('Prefix')!r}, expected 'archive/'"
    )
    tags = and_block.get("Tags")
    assert tags == [{"Key": "ReportType", "Value": "analysis"}], (
        f"Filter.And.Tags should stay a list of one Key/Value map, got {tags!r}"
    )
    assert got2.get("Expiration") == {"Days": 365}, (
        f"the 365-day Expiration did not round-trip: {got2.get('Expiration')!r}"
    )
    assert "Transitions" not in got2, (
        f"rule declared no Transitions but got {got2.get('Transitions')!r} back"
    )


def _get_rules(s3, bucket: str) -> list[dict]:
    """The bucket's lifecycle rules, or [] while the configuration is not yet readable."""
    from botocore.exceptions import ClientError

    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules") or []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        raise


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    s3 = ctx.client("s3")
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
