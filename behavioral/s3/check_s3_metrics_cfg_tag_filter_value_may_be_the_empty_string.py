"""s3-metrics-cfg-tag-filter-value-may-be-the-empty-string."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-tag-filter-value-may-be-the-empty-string"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]

_EMPTY_VALUE = {"Key": "priority", "Value": ""}
_NORMAL = {"Key": "priority", "Value": "high"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metrics tag filter with Value "" is accepted and round-trips beside a normal sibling.

    Both satisfy `Filter.Tag || Filter.And.Tags`, which tests tag presence, not its value.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="EmptyValue",
        MetricsConfiguration={"Id": "EmptyValue", "Filter": {"Tag": dict(_EMPTY_VALUE)}})
    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="NormalValue",
        MetricsConfiguration={"Id": "NormalValue", "Filter": {"Tag": dict(_NORMAL)}})

    by_id = {c["Id"]: c for c in _configs(s3, bucket)}
    assert sorted(by_id) == ["EmptyValue", "NormalValue"], (
        f"the bucket must carry exactly the two configurations written; it carries {sorted(by_id)!r} — "
        f"an empty tag value must not cause the configuration to be dropped at the write"
    )

    empty = by_id["EmptyValue"].get("Filter")
    assert empty == {"Tag": _EMPTY_VALUE}, (
        f"a tag filter with an empty Value must round-trip as exactly {{'Tag': {_EMPTY_VALUE!r}}}; got "
        f"{empty!r}. Dropping the member, or the Value, silently removes this bucket from the answer"
    )
    normal = by_id["NormalValue"].get("Filter")
    assert normal == {"Tag": _NORMAL}, (
        f"the normally-valued sibling must round-trip as {{'Tag': {_NORMAL!r}}}, so the assertion "
        f"above is not satisfied by an emulator echoing whatever it was last sent; got {normal!r}"
    )

    selected = sorted(c["Id"] for c in _configs(s3, bucket) if _has_tag_filter(c))
    assert selected == ["EmptyValue", "NormalValue"], (
        f"both configurations must satisfy `Filter.Tag || Filter.And.Tags`, because the predicate "
        f"tests presence rather than value; it selected {selected!r}"
    )


def _has_tag_filter(cfg: dict) -> bool:
    """True when the filter holds a single Tag, or an And carrying Tags.

    `is not None` rather than truthiness, so an empty-string tag Value still counts.
    """
    filt = cfg.get("Filter") or {}
    return filt.get("Tag") is not None or (filt.get("And") or {}).get("Tags") is not None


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
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
