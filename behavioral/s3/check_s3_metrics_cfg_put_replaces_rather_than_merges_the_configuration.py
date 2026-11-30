"""s3-metrics-cfg-put-replaces-rather-than-merges-the-configuration."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-put-replaces-rather-than-merges-the-configuration"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Put that omits Filter REPLACES the configuration, clearing the filter rather than merging
    into it, and the replacement stays scoped to the id written: an untouched sibling keeps its own.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    # The sibling: written once, never touched, asserted unchanged at the end.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Sibling",
        MetricsConfiguration={"Id": "Sibling", "Filter": {"Prefix": "sibling/"}})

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

    # The second write drops the Filter and changes nothing else.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject", MetricsConfiguration={"Id": "Subject"})
    second = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Subject")["MetricsConfiguration"]

    assert second == {"Id": "Subject"}, (
        f"a Put that omits Filter must REPLACE the stored document, leaving exactly "
        f"{{'Id': 'Subject'}}; the configuration now reads {second!r}. A merge means a tag filter can "
        f"never be removed, and the bucket answers this task's question wrongly forever"
    )

    sibling = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="Sibling")["MetricsConfiguration"]
    assert sibling.get("Filter") == {"Prefix": "sibling/"}, (
        f"replacement must be scoped to the id written: the untouched sibling must keep its prefix "
        f"filter, but it now reads {sibling!r}"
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
