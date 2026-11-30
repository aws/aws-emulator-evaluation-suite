"""s3-old-buckets-list-buckets-unknown-bucket-region-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-old-buckets-list-buckets-unknown-bucket-region-rejected"
GROUP = "list-buckets-rejected"
SERVICES = ["s3"]
_UNKNOWN_REGION_MSG = "Argument value not-a-region is not a valid AWS Region"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBuckets(BucketRegion="not-a-region") is InvalidArgument (400) with S3's own message;
    BucketRegion naming the endpoint's own region lists the check's bucket.
    """
    region = _regional(ctx)
    name = _new_bucket(ctx, "sim2real-scn-oldb-br-", region)
    s3 = ctx.client("s3", region=region)
    _poll(lambda: len(_list_all(s3, Prefix=name)), lambda n: n == 1, timeout_s=60.0,
          description=f"{name} lists")

    code, status, message = _error(lambda: s3.list_buckets(Prefix=name, BucketRegion="not-a-region"))
    assert (code, status) == ("InvalidArgument", 400), (
        f"BucketRegion='not-a-region' must be rejected InvalidArgument/400; got {code!r}/{status!r}"
    )
    assert message == _UNKNOWN_REGION_MSG, (
        f"InvalidArgument for BucketRegion='not-a-region' must carry S3's own message; got {message!r}"
    )
    control = [b["Name"] for b in s3.list_buckets(Prefix=name, BucketRegion=region).get("Buckets") or []]
    assert control == [name], f"the positive control BucketRegion={region!r} must list {name!r}; got {control!r}"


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
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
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


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
