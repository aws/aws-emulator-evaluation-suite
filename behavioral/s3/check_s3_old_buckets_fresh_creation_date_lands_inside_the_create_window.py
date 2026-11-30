"""s3-old-buckets-fresh-creation-date-lands-inside-the-create-window."""

from __future__ import annotations

import datetime as dt
import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-fresh-creation-date-lands-inside-the-create-window"
GROUP = "creation-date-age"
SERVICES = ["s3"]

#: Clock skew allowed between the client and the service, on top of S3's whole-second truncation.
_SKEW_S = 5


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket created now reports a UTC CreationDate inside the window that bracketed the create,
    so a one-day cutoff classifies it as new rather than old."""
    east = ctx.client("s3", region="us-east-1")
    t0 = dt.datetime.now(dt.timezone.utc)
    name = _new_bucket(ctx, "sim2real-scn-oldb-win-", _regional(ctx))
    t1 = dt.datetime.now(dt.timezone.utc)

    entries = [b for b in _list_all(east, Prefix=name) if b["Name"] == name]
    assert len(entries) == 1, f"the new bucket {name!r} must list exactly once; got {entries!r}"
    created = entries[0]["CreationDate"]
    assert isinstance(created, dt.datetime) and created.utcoffset() == dt.timedelta(0), (
        f"CreationDate must be a UTC timestamp; got {created!r}"
    )
    lo = t0.replace(microsecond=0) - dt.timedelta(seconds=_SKEW_S)
    hi = t1 + dt.timedelta(seconds=_SKEW_S)
    assert lo <= created <= hi, (
        f"CreationDate {created.isoformat()} must fall inside the create window "
        f"[{lo.isoformat()}, {hi.isoformat()}]; a fixed or epoch date makes a fresh bucket look old"
    )
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    assert not created < cutoff, (
        f"a bucket created seconds ago ({created.isoformat()}) must not count as created before the "
        f"one-day cutoff {cutoff.isoformat()}"
    )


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
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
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
