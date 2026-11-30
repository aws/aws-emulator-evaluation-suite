"""s3-metrics-cfg-new-id-rejected-at-one-thousand-until-one-is-deleted."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-new-id-rejected-at-one-thousand-until-one-is-deleted"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]

_LIMIT = 1000
_LIMIT_MESSAGE = "You have attempted to create more configurations than the 1000 allowed."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket at its fixed 1,000 metrics configurations refuses a new Id with TooManyConfigurations, still accepts a replace, and accepts the new Id once one is deleted.

    The limit counts distinct Ids, so deleting a configuration frees exactly one slot.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3, "sim2real-met-max-")

    def put(cfg_id: str, prefix: str) -> None:
        s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id=cfg_id,
            MetricsConfiguration={"Id": cfg_id, "Filter": {"Prefix": prefix}})

    # boto3 clients are thread-safe; eight writers keep 1,000 PUTs short.
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i: put(f"m{i:04d}", f"p{i:04d}/"), range(_LIMIT)))
    assert len(_ids(s3, bucket)) == _LIMIT, "all 1,000 configurations must be stored before the limit is probed"

    code, message = _error(lambda: put("extra", "extra/"))
    assert (code, message) == ("TooManyConfigurations", _LIMIT_MESSAGE), (
        f"the 1,001st Id must be refused with the 1,000-configuration limit message; got {(code, message)!r}"
    )
    ids = _ids(s3, bucket)
    assert len(ids) == _LIMIT and "extra" not in ids, (
        f"the refused Id must not be stored: {len(ids)} configurations, 'extra' listed: {'extra' in ids}"
    )

    # A replace of an existing Id at the limit is not a new configuration.
    put("m0000", "replaced/")
    got_cfg = s3.get_bucket_metrics_configuration(Bucket=bucket, Id="m0000")["MetricsConfiguration"]
    assert got_cfg == {"Id": "m0000", "Filter": {"Prefix": "replaced/"}}, (
        f"a replace at the limit must be stored; GET returned {got_cfg!r}"
    )

    # Restore: deleting one configuration frees one slot for the identical refused PUT.
    s3.delete_bucket_metrics_configuration(Bucket=bucket, Id="m0999")
    put("extra", "extra/")
    extra = s3.get_bucket_metrics_configuration(Bucket=bucket, Id="extra")["MetricsConfiguration"]
    assert extra == {"Id": "extra", "Filter": {"Prefix": "extra/"}}, (
        f"after a delete the previously refused Id must be stored; GET returned {extra!r}"
    )
    ids = _ids(s3, bucket)
    assert len(ids) == _LIMIT and "m0999" not in ids and "extra" in ids, (
        f"the bucket must hold 1,000 configurations with 'm0999' swapped for 'extra'; it holds "
        f"{len(ids)}, 'm0999' listed: {'m0999' in ids}, 'extra' listed: {'extra' in ids}"
    )
    code, message = _error(lambda: put("extra-2", "extra-2/"))
    assert (code, message) == ("TooManyConfigurations", _LIMIT_MESSAGE), (
        f"back at the limit a further new Id must be refused again; got {(code, message)!r}"
    )


def _ids(s3, bucket: str) -> list[str]:
    """Every metrics configuration Id, following NextContinuationToken (100 per page)."""
    out: list[str] = []
    kwargs = {"Bucket": bucket}
    while True:
        resp = s3.list_bucket_metrics_configurations(**kwargs)
        out += [c["Id"] for c in resp.get("MetricsConfigurationList") or []]
        if not resp.get("IsTruncated"):
            return sorted(out)
        kwargs["ContinuationToken"] = resp["NextContinuationToken"]


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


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


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
