"""s3-metrics-cfg-get-per-id-matches-the-list-entry."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-get-per-id-matches-the-list-entry"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]

#: Four configurations spanning every legal filter shape, so a per-id read that reconstructs a
#: document from a template rather than returning what was stored diverges on at least one.
_SHAPES = {
    "NoFilter": None,
    "PrefixOnly": {"Prefix": "important/"},
    "SingleTag": {"Tag": {"Key": "priority", "Value": "high"}},
    "PrefixAndTags": {"And": {"Prefix": "important/", "Tags": [
        {"Key": "priority", "Value": "high"}, {"Key": "team", "Value": "core"}]}},
}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One list call and N per-id calls are two routes to the same documents and must agree exactly,
    including on whether the optional Filter member is present at all, for every legal filter shape.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    for cfg_id, filt in _SHAPES.items():
        cfg = {"Id": cfg_id}
        if filt is not None:
            cfg["Filter"] = filt
        s3.put_bucket_metrics_configuration(Bucket=bucket, Id=cfg_id, MetricsConfiguration=cfg)

    listed = {c["Id"]: c for c in _configs(s3, bucket)}
    # Cardinality BEFORE the loop: an empty mapping makes every comparison below vacuous.
    assert sorted(listed) == sorted(_SHAPES), (
        f"the list must report exactly {sorted(_SHAPES)!r}; it reported {sorted(listed)!r}"
    )

    fetched = {
        cfg_id: s3.get_bucket_metrics_configuration(
            Bucket=bucket, Id=cfg_id)["MetricsConfiguration"]
        for cfg_id in sorted(_SHAPES)
    }
    assert sorted(fetched) == sorted(listed), (
        f"N per-id reads resolved {sorted(fetched)!r} while the single list call resolved "
        f"{sorted(listed)!r}"
    )
    for cfg_id in sorted(_SHAPES):
        assert fetched[cfg_id] == listed[cfg_id], (
            f"the per-id read of {cfg_id!r} returned {fetched[cfg_id]!r} but the list entry for the "
            f"same configuration is {listed[cfg_id]!r} — two routes to one document must agree, "
            f"including on whether Filter is present at all"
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
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
