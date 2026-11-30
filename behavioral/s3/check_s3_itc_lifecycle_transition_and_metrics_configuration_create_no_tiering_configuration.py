"""s3-itc-lifecycle-transition-and-metrics-configuration-create-no-tiering-configuration."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-itc-lifecycle-transition-and-metrics-configuration-create-no-tiering-configuration"
GROUP = "itc-environment"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lifecycle transition into INTELLIGENT_TIERING plus a metrics configuration does not create
    an Intelligent-Tiering configuration: List omits the list key, and both sub-resources read back.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-env-")
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [{
        "ID": "into-it", "Status": "Enabled", "Filter": {"Prefix": "data/"},
        "Transitions": [{"Days": 0, "StorageClass": "INTELLIGENT_TIERING"}],
    }]})
    s3.put_bucket_metrics_configuration(Bucket=bucket, Id="EntireBucketMetrics",
                                        MetricsConfiguration={"Id": "EntireBucketMetrics"})

    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [(r["ID"], r["Transitions"]) for r in rules] == [
        ("into-it", [{"Days": 0, "StorageClass": "INTELLIGENT_TIERING"}])], (
        f"the lifecycle transition into INTELLIGENT_TIERING must read back as written; got {rules!r}"
    )
    metrics = [m["Id"] for m in s3.list_bucket_metrics_configurations(Bucket=bucket).get(
        "MetricsConfigurationList") or []]
    assert metrics == ["EntireBucketMetrics"], f"the metrics configuration must be listed; got {metrics!r}"

    page = _list_page(s3, bucket)
    assert page == {"IsTruncated": False}, (
        f"neither a lifecycle transition into the class nor a metrics configuration is an "
        f"Intelligent-Tiering configuration; List reports {page!r}"
    )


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
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket.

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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
