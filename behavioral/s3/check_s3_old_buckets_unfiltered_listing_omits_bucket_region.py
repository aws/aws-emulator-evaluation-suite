"""s3-old-buckets-unfiltered-listing-omits-bucket-region."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-unfiltered-listing-omits-bucket-region"
GROUP = "list-buckets-shape"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A parameterless ListBuckets entry carries Name, CreationDate and BucketArn but OMITS BucketRegion;
    the same bucket listed with a Prefix carries BucketRegion naming its home region.
    """
    region = _regional(ctx)
    name = _new_bucket(ctx, "sim2real-scn-oldb-shp-", region)
    for endpoint in ("us-east-1", region):
        s3 = ctx.client("s3", region=endpoint)
        bare = _poll(lambda s3=s3: [b for b in s3.list_buckets()["Buckets"] if b["Name"] == name],
                     lambda e: len(e) == 1, timeout_s=60.0,
                     description=f"{name} in the parameterless listing via {endpoint}")[0]
        assert sorted(bare) == ["BucketArn", "CreationDate", "Name"], (
            f"via {endpoint}, a parameterless ListBuckets entry must carry exactly Name, CreationDate and "
            f"BucketArn; got keys {sorted(bare)!r}"
        )
        filtered = [b for b in s3.list_buckets(Prefix=name)["Buckets"] if b["Name"] == name]
        assert len(filtered) == 1, f"via {endpoint}, Prefix={name!r} must list it once; got {filtered!r}"
        assert filtered[0].get("BucketRegion") == region, (
            f"via {endpoint}, the Prefix-filtered entry must carry BucketRegion={region!r}; got "
            f"{filtered[0]!r}"
        )


# ===== helpers (self-contained) =====
def _regional(ctx) -> str:
    """A region whose S3 endpoint is NOT us-east-1: the client region, or us-west-2 when that is us-east-1.

    The task's answer depends on WHICH endpoint lists the buckets, so every check here pins both views
    explicitly instead of inheriting whatever region the run happens to use.
    """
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
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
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
