"""s3-old-buckets-us-east-1-view-keeps-creation-date-across-config-writes."""

from __future__ import annotations

import datetime as dt
import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-us-east-1-view-keeps-creation-date-across-config-writes"
GROUP = "creation-date-views"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listed through us-east-1, a bucket's CreationDate does not move when its configuration is
    written afterwards (tagging, versioning, encryption)."""
    region = _regional(ctx)
    east = ctx.client("s3", region="us-east-1")
    s3 = ctx.client("s3", region=region)
    name = _new_bucket(ctx, "sim2real-scn-oldb-im-", region)
    before = _poll(lambda: _dates(east, name), lambda d: name in d, timeout_s=60.0,
                   description=f"{name} lists via us-east-1")[name]

    # Writes must land at least a second after the creation instant, or a date that DID move would be
    # indistinguishable at S3's whole-second resolution.
    _poll(lambda: dt.datetime.now(dt.timezone.utc), lambda now: now >= before + dt.timedelta(seconds=2),
          timeout_s=30.0, interval_s=0.5, description="the clock passes the creation second")
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "probe", "Value": "age"}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})

    # Barrier: the writes are visible before the absence-of-change is judged.
    tagset = _poll(lambda: s3.get_bucket_tagging(Bucket=name)["TagSet"],
                   lambda t: t == [{"Key": "probe", "Value": "age"}], timeout_s=60.0,
                   description="the tag write is readable")
    assert tagset == [{"Key": "probe", "Value": "age"}], f"tag write not readable: {tagset!r}"
    status = s3.get_bucket_versioning(Bucket=name).get("Status")
    assert status == "Enabled", f"the versioning write must be readable; got {status!r}"

    after = _dates(east, name)[name]
    assert after == before, (
        f"via us-east-1 the CreationDate must survive configuration writes unchanged: "
        f"{before.isoformat()} -> {after.isoformat()}"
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
