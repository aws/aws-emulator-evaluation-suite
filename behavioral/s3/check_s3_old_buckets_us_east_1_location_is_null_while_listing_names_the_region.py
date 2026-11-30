"""s3-old-buckets-us-east-1-location-is-null-while-listing-names-the-region."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-us-east-1-location-is-null-while-listing-names-the-region"
GROUP = "bucket-region-views"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a us-east-1 bucket GetBucketLocation returns a null LocationConstraint while the filtered
    listing and HeadBucket name "us-east-1"; a regional bucket reports its region in all three."""
    region = _regional(ctx)
    tok = ctx.unique_name("sim2real-scn-oldb-loc-")
    east_home = _new_bucket(ctx, f"{tok}-e", "us-east-1", exact=True)
    here = _new_bucket(ctx, f"{tok}-r", region, exact=True)
    s3 = ctx.client("s3", region=region)

    listed = _poll(lambda: {b["Name"]: b.get("BucketRegion") for b in _list_all(s3, Prefix=tok)},
                   lambda d: len(d) == 2, timeout_s=60.0, description="both buckets list")
    assert listed == {east_home: "us-east-1", here: region}, (
        f"the filtered listing must name each bucket's home region; got {listed!r}"
    )
    loc_e = ctx.client("s3", region="us-east-1").get_bucket_location(Bucket=east_home)
    assert "LocationConstraint" in loc_e and loc_e["LocationConstraint"] is None, (
        f"GetBucketLocation for a us-east-1 bucket must return a null LocationConstraint; got "
        f"{loc_e.get('LocationConstraint')!r}"
    )
    loc_r = s3.get_bucket_location(Bucket=here).get("LocationConstraint")
    assert loc_r == region, f"GetBucketLocation for a {region} bucket must say {region!r}; got {loc_r!r}"
    head_e = s3.head_bucket(Bucket=east_home).get("BucketRegion")
    assert head_e == "us-east-1", f"HeadBucket must name 'us-east-1' (not null); got {head_e!r}"
    head_r = s3.head_bucket(Bucket=here).get("BucketRegion")
    assert head_r == region, f"HeadBucket must name {region!r}; got {head_r!r}"


def _regional(ctx) -> str:
    """A non-us-east-1 region: ctx.region, or us-west-2 when ctx.region is us-east-1."""
    return ctx.region if ctx.region != "us-east-1" else "us-west-2"


def _new_bucket(ctx, prefix_or_name: str, region: str, *, exact: bool = False) -> str:
    """Create a bucket homed in `region` and register its teardown immediately."""
    name = prefix_or_name if exact else ctx.unique_name(prefix_or_name)
    s3 = ctx.client("s3", region=region)
    params = {"Bucket": name}
    if region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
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


def _list_all(s3, **kwargs) -> list[dict]:
    """Every bucket entry, following ContinuationToken. MaxBuckets is what turns the token on."""
    out: list[dict] = []
    params = {"MaxBuckets": 1000, **kwargs}
    while True:
        resp = s3.list_buckets(**params)
        out += resp.get("Buckets") or []
        token = resp.get("ContinuationToken")
        if not token:
            return out
        params["ContinuationToken"] = token


def _dates(s3, prefix: str) -> dict[str, object]:
    """name -> CreationDate for every bucket under `prefix`, as this endpoint reports it."""
    return {b["Name"]: b["CreationDate"] for b in _list_all(s3, Prefix=prefix)}


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, int]:
    """(code, HTTP status) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
