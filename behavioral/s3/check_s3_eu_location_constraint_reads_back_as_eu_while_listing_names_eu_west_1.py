"""s3-eu-location-constraint-reads-back-as-eu-while-listing-names-eu-west-1."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-eu-location-constraint-reads-back-as-eu-while-listing-names-eu-west-1"
GROUP = "bucket-inventory"
SERVICES = ["s3"]


# region-pinned: the legacy "EU" location constraint exists only for eu-west-1.
_EU_REGION = "eu-west-1"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket created with the legacy LocationConstraint "EU" reads back "EU" from GetBucketLocation
    while ListBuckets and HeadBucket name its region eu-west-1, as for one created with "eu-west-1".
    """
    s3 = ctx.client("s3", region=_EU_REGION)
    tok = ctx.unique_name("sim2real-euloc-")
    legacy = _new_named_bucket(ctx, s3, f"{tok}-eu", "EU")
    modern = _new_named_bucket(ctx, s3, f"{tok}-west", _EU_REGION)

    locations = {b: s3.get_bucket_location(Bucket=b).get("LocationConstraint") for b in (legacy, modern)}
    assert locations == {legacy: "EU", modern: _EU_REGION}, (
        f"GetBucketLocation must echo the constraint each bucket was created with; got {locations!r}"
    )
    listed = _poll_until(
        lambda: {b["Name"]: b.get("BucketRegion") for b in s3.list_buckets(Prefix=tok).get("Buckets") or []},
        lambda d: len(d) == 2, timeout_s=60.0, description="both buckets list under the prefix")
    assert listed == {legacy: _EU_REGION, modern: _EU_REGION}, (
        f"ListBuckets must name the region, not the legacy constraint, for both; got {listed!r}"
    )
    heads = {b: s3.head_bucket(Bucket=b).get("BucketRegion") for b in (legacy, modern)}
    assert heads == {legacy: _EU_REGION, modern: _EU_REGION}, (
        f"HeadBucket must name eu-west-1 for both buckets; got {heads!r}"
    )


def _new_named_bucket(ctx, s3, name: str, constraint: str) -> str:
    """Create bucket `name` with LocationConstraint `constraint` and register its teardown at once."""
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": constraint})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



def _poll_until(probe, predicate, *, timeout_s: float = 120.0, interval_s: float = 2.0,
                description: str = "condition"):
    """Return the first probe() result satisfying predicate; raise naming the last one on timeout."""
    import time

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last result: {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
