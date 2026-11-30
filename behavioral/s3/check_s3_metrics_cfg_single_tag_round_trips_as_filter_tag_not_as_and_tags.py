"""s3-metrics-cfg-single-tag-round-trips-as-filter-tag-not-as-and-tags."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-single-tag-round-trips-as-filter-tag-not-as-and-tags"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One tag round-trips as the singular Filter.Tag with no And; two tags round-trip as
    Filter.And.Tags with no bare Tag beside it, on the same bucket. The two spellings are not
    interchangeable: a caller matching on one breaks if the predicate count is normalised away.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="OneTag",
        MetricsConfiguration={"Id": "OneTag",
                              "Filter": {"Tag": {"Key": "priority", "Value": "high"}}})
    # Two predicates are required for `And`, so two tags is its cheapest legal form.
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="TwoTags",
        MetricsConfiguration={"Id": "TwoTags", "Filter": {"And": {"Tags": [
            {"Key": "priority", "Value": "high"},
            {"Key": "team", "Value": "core"}]}}})

    by_id = {c["Id"]: c for c in _configs(s3, bucket)}
    assert sorted(by_id) == ["OneTag", "TwoTags"], (
        f"the bucket must carry exactly the two configurations written; it carries {sorted(by_id)!r}"
    )

    one = by_id["OneTag"].get("Filter")
    assert one == {"Tag": {"Key": "priority", "Value": "high"}}, (
        f"a single tag must round-trip as the SINGULAR Filter.Tag, exactly "
        f"{{'Tag': {{'Key': 'priority', 'Value': 'high'}}}}; got {one!r}. Normalising it to "
        f"And.Tags changes the document every caller matching on Filter.Tag reads"
    )
    assert "And" not in one, (
        f"the one-tag configuration must not carry an And at all; its filter is {one!r}"
    )

    two = by_id["TwoTags"].get("Filter")
    assert two == {"And": {"Tags": [{"Key": "priority", "Value": "high"},
                                    {"Key": "team", "Value": "core"}]}}, (
        f"two tags must round-trip as Filter.And.Tags, a list-of-maps in the order written; got "
        f"{two!r} — this is the arm that stops the assertion above being satisfied by an emulator "
        f"that always emits the singular spelling"
    )
    assert "Tag" not in two, (
        f"the two-tag configuration must not also carry a singular Tag; its filter is {two!r}"
    )


def _configs(s3, bucket: str) -> list[dict]:
    """Every metrics configuration, following ContinuationToken (the list caps at 100 per page)."""
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_metrics_configurations(**kwargs)
        out += resp.get("MetricsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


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
