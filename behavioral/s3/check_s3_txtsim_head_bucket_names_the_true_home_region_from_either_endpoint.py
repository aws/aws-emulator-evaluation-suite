"""s3-txtsim-head-bucket-names-the-true-home-region-from-either-endpoint."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-txtsim-head-bucket-names-the-true-home-region-from-either-endpoint"
GROUP = "derivation"
SERVICES = ["s3"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """HeadBucket's BucketRegion names a bucket's true home region from EITHER region's endpoint,
    for a bucket homed in us-east-1 and one homed in us-west-2: a derivation script that looks up
    one bucket at a time never has to know, let alone dial, the home region before it asks.
    """
    # region-pinned: this derivation is defined only for the scenario's two home regions.
    estate = ctx.unique_name("sim2real-txtsim-")
    east = _make_bucket(ctx, f"{estate}-east", region="us-east-1")
    west = _make_bucket(ctx, f"{estate}-west", region="us-west-2")
    buckets = {"us-east-1": east, "us-west-2": west}

    seen = {}
    for endpoint in ("us-east-1", "us-west-2"):
        regional = ctx.client("s3", region=endpoint)
        for home, name in buckets.items():
            seen[(endpoint, name)] = regional.head_bucket(Bucket=name).get("BucketRegion")
    assert seen == {
        ("us-east-1", east): "us-east-1", ("us-east-1", west): "us-west-2",
        ("us-west-2", east): "us-east-1", ("us-west-2", west): "us-west-2",
    }, (
        f"HeadBucket's BucketRegion must name each bucket's true home region no matter which "
        f"region's endpoint signs the request; observed {seen!r}"
    )


# ===== helpers (self-contained) =====
def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _make_bucket(ctx, name: str, *, region: str) -> str:
    """Create `name` in `region` and register its purge FIRST.

    us-east-1 is the one region whose CreateBucket takes NO LocationConstraint; every other region
    requires one naming itself.
    """
    s3 = ctx.client("s3", region=region)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    kwargs = {"Bucket": name}
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    _poll_until(lambda: _bucket_answers(s3, name), bool, timeout_s=60.0,
                description=f"bucket {name} answers HeadBucket")
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "behavioral"}]})
    return name


def _bucket_answers(s3, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
