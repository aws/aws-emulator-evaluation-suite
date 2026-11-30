"""s3-metrics-cfg-prefix-only-filter-carries-no-tag-and-no-and."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-prefix-only-filter-carries-no-tag-and-no-and"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-putting a tag-filtered configuration as prefix-only replaces the Tag, not merges it in:
    the survivor is a bare Filter.Prefix carrying neither Tag nor And. An untouched sibling proves
    the replacement is scoped to the id re-put, not a bucket-wide reset.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    # The sibling: written once as tag-filtered, never touched, asserted unchanged at the end.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Sibling",
        MetricsConfiguration={"Id": "Sibling",
                              "Filter": {"Tag": {"Key": "team", "Value": "core"}}})

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject",
        MetricsConfiguration={"Id": "Subject",
                              "Filter": {"Tag": {"Key": "priority", "Value": "high"}}})
    first = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject")["MetricsConfiguration"]
    assert first.get("Filter") == {"Tag": {"Key": "priority", "Value": "high"}}, (
        f"setup must land the tag filter before it can be shown to disappear; the first write read "
        f"back as {first!r}"
    )

    # Re-put Subject as prefix-only: the tag must go, not merge into an And.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject",
        MetricsConfiguration={"Id": "Subject", "Filter": {"Prefix": "important/"}})
    second = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject")["MetricsConfiguration"]
    assert second.get("Filter") == {"Prefix": "important/"}, (
        f"a Put that replaces Tag with Prefix must land exactly {{'Prefix': 'important/'}}; got "
        f"{second.get('Filter')!r}. A merge would wrap both predicates under And, or leave the stale "
        f"Tag behind, and either survivor still matches a tag predicate it should fail"
    )
    assert "Tag" not in second["Filter"] and "And" not in second["Filter"], (
        f"the replaced filter must carry neither the old Tag nor an And wrapper; it carries "
        f"{second['Filter']!r}"
    )

    sibling = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Sibling")["MetricsConfiguration"]
    assert sibling.get("Filter") == {"Tag": {"Key": "team", "Value": "core"}}, (
        f"the replacement above must be scoped to Subject alone; the untouched sibling now reads "
        f"{sibling!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is S3's region-less default: CreateBucketConfiguration must be omitted there
    # or the call is rejected, so this literal names that special case, not a pinned region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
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
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
