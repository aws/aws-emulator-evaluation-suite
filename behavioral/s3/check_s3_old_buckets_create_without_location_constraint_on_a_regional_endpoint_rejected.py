"""s3-old-buckets-create-without-location-constraint-on-a-regional-endpoint-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-old-buckets-create-without-location-constraint-on-a-regional-endpoint-rejected"
GROUP = "create-bucket-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_UNSPECIFIED_MSG = (
    "The unspecified location constraint is incompatible for the region specific endpoint this "
    "request was sent to."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket with no LocationConstraint on a non-us-east-1 endpoint is
    IllegalLocationConstraintException (400) and creates nothing; the same name with the matching
    constraint then creates in that region."""
    region = _regional(ctx)
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name("sim2real-scn-oldb-nl-")

    # Registered BEFORE the attempt: a target that wrongly accepts the create must not leak it, and the
    # positive control below creates this same name.
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    code, status, message = _error(lambda: s3.create_bucket(Bucket=name))
    assert (code, status) == ("IllegalLocationConstraintException", 400), (
        f"CreateBucket with no LocationConstraint via {region} must be rejected "
        f"IllegalLocationConstraintException/400; got {code!r}/{status!r}"
    )
    assert message == _UNSPECIFIED_MSG, (
        f"the refusal must carry the exact message {_UNSPECIFIED_MSG!r}; "
        f"got {message!r}"
    )
    listed = [b["Name"] for b in _list_all(s3, Prefix=name)]
    assert listed == [], f"the rejected create must not have made {name!r}; listing gave {listed!r}"

    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})
    after = _poll(lambda: [b.get("BucketRegion") for b in _list_all(s3, Prefix=name)],
                  lambda r: len(r) == 1, timeout_s=60.0, description=f"{name} lists")
    assert after == [region], f"the positive control must create {name!r} in {region!r}; got {after!r}"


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


def _error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the ClientError fn() raises; fails when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
