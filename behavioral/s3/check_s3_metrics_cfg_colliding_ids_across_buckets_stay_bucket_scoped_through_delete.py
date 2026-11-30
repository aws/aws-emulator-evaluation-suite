"""s3-metrics-cfg-colliding-ids-across-buckets-stay-bucket-scoped-through-delete."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-colliding-ids-across-buckets-stay-bucket-scoped-through-delete"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metrics configuration Id is scoped to its own bucket, through create, list and delete.

    Two buckets using the identical Id must keep independent filters, and deleting one must not
    touch the other — a per-account key would make a multi-bucket walk cross-attribute filters.
    """
    s3 = ctx.client("s3")
    tagged = _new_bucket(ctx, s3, "sim2real-scn-met-tag-")
    prefixed = _new_bucket(ctx, s3, "sim2real-scn-met-pfx-")

    s3.put_bucket_metrics_configuration(
        Bucket=tagged, Id="Shared",
        MetricsConfiguration={"Id": "Shared",
                              "Filter": {"Tag": {"Key": "priority", "Value": "high"}}})
    s3.put_bucket_metrics_configuration(
        Bucket=prefixed, Id="Shared",
        MetricsConfiguration={"Id": "Shared", "Filter": {"Prefix": "important/"}})

    tagged_cfg = _only_config(s3, tagged)
    assert tagged_cfg == {"Id": "Shared", "Filter": {"Tag": {"Key": "priority", "Value": "high"}}}, (
        f"bucket {tagged!r} must report its OWN tag filter for Id 'Shared', not the sibling "
        f"bucket's prefix filter; got {tagged_cfg!r}"
    )

    prefixed_cfg = _only_config(s3, prefixed)
    assert prefixed_cfg == {"Id": "Shared", "Filter": {"Prefix": "important/"}}, (
        f"bucket {prefixed!r} must report its OWN prefix filter for Id 'Shared', not the sibling "
        f"bucket's tag filter; got {prefixed_cfg!r}"
    )

    s3.delete_bucket_metrics_configuration(Bucket=tagged, Id="Shared")
    after_delete = _list_body(s3, tagged)
    assert "MetricsConfigurationList" not in after_delete, (
        f"after deleting its only configuration, {tagged!r} must OMIT MetricsConfigurationList "
        f"entirely rather than return it empty; the response body was {after_delete!r}"
    )
    got = _not_found(lambda: s3.get_bucket_metrics_configuration(Bucket=tagged, Id="Shared"))
    assert got == ("NoSuchConfiguration", "The specified configuration does not exist."), (
        f"GetBucketMetricsConfiguration('Shared') on {tagged!r} must fail NoSuchConfiguration once "
        f"deleted; got {got!r}"
    )

    # The independent read, at the bucket the delete above never named: deleting Id 'Shared' on
    # `tagged` must leave the identically-Id'd configuration on `prefixed` completely untouched.
    still_there = _only_config(s3, prefixed)
    assert still_there == {"Id": "Shared", "Filter": {"Prefix": "important/"}}, (
        f"deleting Id 'Shared' on {tagged!r} must not affect the unrelated bucket {prefixed!r}; "
        f"its configuration is now {still_there!r}"
    )


def _only_config(s3, bucket: str) -> dict:
    """The bucket's sole metrics configuration; fails loudly if that is not exactly what is there."""
    configs = s3.list_bucket_metrics_configurations(Bucket=bucket).get("MetricsConfigurationList")
    assert isinstance(configs, list) and len(configs) == 1, (
        f"bucket {bucket!r} must carry exactly one metrics configuration; got {configs!r}"
    )
    return configs[0]


def _list_body(s3, bucket: str) -> dict:
    """The raw ListBucketMetricsConfigurations body, minus ResponseMetadata."""
    resp = s3.list_bucket_metrics_configurations(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _not_found(fn) -> tuple:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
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
    from botocore.exceptions import ClientError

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
