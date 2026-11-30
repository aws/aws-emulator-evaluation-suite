"""s3-old-buckets-regional-recreate-of-an-owned-bucket-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-regional-recreate-of-an-owned-bucket-rejected"
GROUP = "create-bucket-idempotency"
SERVICES = ["s3"]

_ALREADY_OWNED_MESSAGE = "Your previous request to create the named bucket succeeded and you already own it."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Outside us-east-1, CreateBucket on a name the caller already owns is rejected
    BucketAlreadyOwnedByYou/409 without moving the owned bucket's CreationDate or count, and the
    identical call succeeds once that bucket is actually gone — pairing the us-east-1 sibling's 200.
    """
    region = _regional(ctx)
    s3 = ctx.client("s3", region=region)
    name = _new_bucket(ctx, "sim2real-scn-oldb-rr-", region)
    first = _poll(lambda: _dates(s3, name), lambda d: name in d, timeout_s=60.0,
                  description=f"{name} lists")[name]

    code, status, message = _error(lambda: s3.create_bucket(
        Bucket=name, CreateBucketConfiguration={"LocationConstraint": region}))
    assert (code, status) == ("BucketAlreadyOwnedByYou", 409), (
        f"re-creating an owned bucket in {region} must be rejected BucketAlreadyOwnedByYou/409; got "
        f"{code!r}/{status!r}"
    )
    assert message == _ALREADY_OWNED_MESSAGE, f"unexpected rejection message: {message!r}"

    after = _dates(s3, name)
    assert list(after) == [name], f"the account must still list {name!r} exactly once; got {list(after)!r}"
    assert after[name] == first, (
        f"a rejected re-create must not reset {name!r}'s CreationDate: {first.isoformat()} -> "
        f"{after[name].isoformat()}"
    )
    head = s3.head_bucket(Bucket=name).get("BucketRegion")
    assert head == region, f"the positive control: the original bucket must still answer HeadBucket in {region!r}; got {head!r}"

    # Restore leg: once the owned bucket is actually gone, the identical create succeeds — proving
    # the rejection was "you already own this name", not a blanket ban on a second create.
    s3.delete_bucket(Bucket=name)
    gone_code, gone_status, _ = _error(lambda: s3.head_bucket(Bucket=name))
    assert (gone_code, gone_status) == ("404", 404), (
        f"head_bucket of the deleted bucket {name!r} must 404; got {gone_code!r}/{gone_status!r}"
    )
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})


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


def _error(fn) -> tuple[str, int, str | None]:
    """(code, HTTP status, message) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
