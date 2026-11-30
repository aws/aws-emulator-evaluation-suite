"""s3-old-buckets-regional-view-advances-creation-date-on-a-config-write."""

from __future__ import annotations

import datetime as dt
import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-regional-view-advances-creation-date-on-a-config-write"
GROUP = "creation-date-views"
SERVICES = ["s3"]

_SKEW_S = 5


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listed through a regional (non-us-east-1) endpoint, a bucket's CreationDate ADVANCES to the time
    of its last configuration write, while the us-east-1 view keeps the original, as documented
    ("the creation date can change when you make changes to your bucket").
    """
    region = _regional(ctx)
    east = ctx.client("s3", region="us-east-1")
    s3 = ctx.client("s3", region=region)
    name = _new_bucket(ctx, "sim2real-scn-oldb-adv-", region)
    original = _poll(lambda: _dates(east, name), lambda d: name in d, timeout_s=60.0,
                     description=f"{name} lists via us-east-1")[name]
    regional_before = _dates(s3, name)[name]
    assert regional_before == original, (
        f"before any write both views must agree: us-east-1 {original.isoformat()}, {region} "
        f"{regional_before.isoformat()}"
    )

    _poll(lambda: dt.datetime.now(dt.timezone.utc), lambda now: now >= original + dt.timedelta(seconds=3),
          timeout_s=30.0, interval_s=0.5, description="the clock passes the creation second")
    wrote_at = dt.datetime.now(dt.timezone.utc)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "probe", "Value": "age"}]})

    moved = _poll(lambda: _dates(s3, name)[name], lambda d: d != original, timeout_s=90.0,
                  description=f"the {region} view of {name}'s CreationDate moves after a tag write")
    lo = wrote_at.replace(microsecond=0) - dt.timedelta(seconds=_SKEW_S)
    hi = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=_SKEW_S)
    assert lo <= moved <= hi, (
        f"the {region} view must advance to the time of the configuration write "
        f"[{lo.isoformat()}, {hi.isoformat()}]; it reports {moved.isoformat()} (created "
        f"{original.isoformat()})"
    )
    still = _dates(east, name)[name]
    assert still == original, (
        f"the us-east-1 view must keep the original date while the {region} view moved: "
        f"{original.isoformat()} -> {still.isoformat()}"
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
