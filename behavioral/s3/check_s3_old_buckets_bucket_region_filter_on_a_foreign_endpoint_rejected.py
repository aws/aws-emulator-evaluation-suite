"""s3-old-buckets-bucket-region-filter-on-a-foreign-endpoint-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-bucket-region-filter-on-a-foreign-endpoint-rejected"
GROUP = "list-buckets-rejected"
SERVICES = ["s3"]


_FOREIGN_ENDPOINT_MESSAGE = "Requests with bucket-region specified must be made to the corresponding regional endpoint"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BucketRegion naming a region other than the endpoint it was sent to is InvalidArgument (400)
    in both directions — us-east-1 named via a regional endpoint, and that region named via
    us-east-1 — while each filter sent to its own region's endpoint lists that region's bucket.
    """
    # region-pinned: us-east-1 is S3's original, non-regional endpoint; the mismatch it rejects is
    # defined only against a second, genuinely regional one.
    region = _regional(ctx)
    east_name = _new_bucket(ctx, "sim2real-scn-oldb-fe-e-", "us-east-1")
    west_name = _new_bucket(ctx, "sim2real-scn-oldb-fe-w-", region)
    regional = ctx.client("s3", region=region)
    east = ctx.client("s3", region="us-east-1")
    _poll(lambda: len(_list_all(east, Prefix=east_name)), lambda n: n == 1, timeout_s=60.0,
          description=f"{east_name} lists via us-east-1")
    _poll(lambda: len(_list_all(regional, Prefix=west_name)), lambda n: n == 1, timeout_s=60.0,
          description=f"{west_name} lists via {region}")

    code, message, status = _error(
        lambda: regional.list_buckets(Prefix=east_name, BucketRegion="us-east-1"))
    assert (code, message, status) == ("InvalidArgument", _FOREIGN_ENDPOINT_MESSAGE, 400), (
        f"BucketRegion='us-east-1' via the {region} endpoint must be rejected InvalidArgument/400 "
        f"{_FOREIGN_ENDPOINT_MESSAGE!r}; got {code!r}/{message!r}/{status!r}"
    )
    code2, message2, status2 = _error(
        lambda: east.list_buckets(Prefix=west_name, BucketRegion=region))
    assert (code2, message2, status2) == ("InvalidArgument", _FOREIGN_ENDPOINT_MESSAGE, 400), (
        f"BucketRegion={region!r} via the us-east-1 endpoint must be rejected InvalidArgument/400 "
        f"{_FOREIGN_ENDPOINT_MESSAGE!r}; got {code2!r}/{message2!r}/{status2!r}"
    )

    control_east = [b["Name"] for b in
                     east.list_buckets(Prefix=east_name, BucketRegion="us-east-1").get("Buckets") or []]
    assert control_east == [east_name], (
        f"the positive control via us-east-1 must list {east_name!r}; got {control_east!r}"
    )
    control_west = [b["Name"] for b in
                     regional.list_buckets(Prefix=west_name, BucketRegion=region).get("Buckets") or []]
    assert control_west == [west_name], (
        f"the positive control via {region} must list {west_name!r}; got {control_west!r}"
    )


def _regional(ctx) -> str:
    """A region whose S3 endpoint is NOT us-east-1: the region, or us-west-2 when that is us-east-1.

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
    """Delete every object version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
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


def _error(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
