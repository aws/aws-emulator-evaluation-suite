"""s3-metrics-cfg-list-key-reverts-to-omitted-after-last-delete."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-list-key-reverts-to-omitted-after-last-delete"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a bucket's last metrics configuration reverts ListBucketMetricsConfigurations to
    OMITTING MetricsConfigurationList, not to returning it empty; the omission is not stuck, so a
    fresh Id put afterward brings the key back alone, and deleting that one reverts it again."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Temp", MetricsConfiguration={"Id": "Temp"})
    with_cfg = s3.list_bucket_metrics_configurations(Bucket=bucket)
    present = with_cfg.get("MetricsConfigurationList")
    assert isinstance(present, list) and [c["Id"] for c in present] == ["Temp"], (
        f"the bucket must report exactly one configuration named 'Temp' before deletion; "
        f"MetricsConfigurationList came back {present!r}"
    )

    s3.delete_bucket_metrics_configuration(Bucket=bucket, Id="Temp")
    first_revert = _list_body(s3, bucket)
    assert first_revert == {"IsTruncated": False}, (
        f"a bucket whose last metrics configuration was just deleted must OMIT "
        f"MetricsConfigurationList rather than return it empty; the response body was {first_revert!r}"
    )
    code, message = _error(lambda: s3.get_bucket_metrics_configuration(Bucket=bucket, Id="Temp"))
    assert code == "NoSuchConfiguration", f"a Get of the just-deleted Id must fail that way; got {code!r}"
    assert message == "The specified configuration does not exist.", message

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="Temp2", MetricsConfiguration={"Id": "Temp2"})
    reappeared = s3.list_bucket_metrics_configurations(Bucket=bucket).get("MetricsConfigurationList")
    assert isinstance(reappeared, list) and [c["Id"] for c in reappeared] == ["Temp2"], (
        f"the omitted key must not be stuck: putting a new configuration after the bucket's last one "
        f"was deleted must bring MetricsConfigurationList back with exactly the new Id 'Temp2', "
        f"neither empty nor still carrying the deleted 'Temp'; got {reappeared!r}"
    )

    s3.delete_bucket_metrics_configuration(Bucket=bucket, Id="Temp2")
    body = _list_body(s3, bucket)
    assert "MetricsConfigurationList" not in body, (
        f"deleting this second, unrelated last configuration must OMIT MetricsConfigurationList "
        f"again, proving the revert-to-omitted behaviour is not a one-time artifact of the bucket's "
        f"first-ever delete; the response body was {body!r}"
    )
    assert body.get("IsTruncated") is False, (
        f"the post-delete response must still carry IsTruncated=False; body was {body!r}"
    )


# ===== helpers (self-contained) =====
def _list_body(s3, bucket: str) -> dict:
    """The raw ListBucketMetricsConfigurations body, minus ResponseMetadata."""
    resp = s3.list_bucket_metrics_configurations(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
