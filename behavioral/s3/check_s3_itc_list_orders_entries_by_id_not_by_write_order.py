"""s3-itc-list-orders-entries-by-id-not-by-write-order."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-list-orders-entries-by-id-not-by-write-order"
GROUP = "itc-config-round-trip"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """List reports configurations sorted by Id, not by write order.

    Written as zeta, alpha, mid, the configurations must come back alpha, mid, zeta; order matters
    to any caller that pages through the list or compares it across buckets.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-ord-")
    written = ["zeta", "alpha", "mid"]
    for cid in written:
        _put(s3, bucket, {"Id": cid, "Status": "Enabled",
                          "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]})
    ids = [e["Id"] for e in s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket).get(
        "IntelligentTieringConfigurationList") or []]
    assert len(ids) == len(written), f"three configurations were written, List reports {ids!r}"
    assert ids == sorted(written), (
        f"List must order by Id ({sorted(written)!r}), not by write order ({written!r}); got {ids!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
