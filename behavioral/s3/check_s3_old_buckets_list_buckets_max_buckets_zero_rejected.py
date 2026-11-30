"""s3-old-buckets-list-buckets-max-buckets-zero-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-old-buckets-list-buckets-max-buckets-zero-rejected"
GROUP = "list-buckets-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBuckets(MaxBuckets=0) is InvalidArgument (400) with S3's own message; MaxBuckets=1 on the
    same prefix returns one entry and a token."""
    tok = ctx.unique_name("sim2real-scn-oldb-m0-")
    region = _regional(ctx)
    for i in range(2):
        _new_bucket(ctx, f"{tok}-{i}", region, exact=True)
    raw = ctx.client("s3", region="us-east-1", config=Config(parameter_validation=False))
    _poll(lambda: len(_list_all(raw, Prefix=tok)), lambda n: n == 2, timeout_s=60.0,
          description="both buckets list")

    code, status, message = _error(lambda: raw.list_buckets(Prefix=tok, MaxBuckets=0))
    assert (code, status) == ("InvalidArgument", 400), (
        f"MaxBuckets=0 must be rejected InvalidArgument/400; got {code!r}/{status!r}"
    )
    assert message == "Argument max-buckets must be an integer between 1 and 10000", (
        f"InvalidArgument for MaxBuckets=0 must carry S3's own message; got {message!r}"
    )
    control = raw.list_buckets(Prefix=tok, MaxBuckets=1)
    assert len(control.get("Buckets") or []) == 1 and control.get("ContinuationToken"), (
        f"the positive control MaxBuckets=1 must return one entry and a token; got "
        f"{len(control.get('Buckets') or [])} entries, token={bool(control.get('ContinuationToken'))}"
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
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _teardown(undo, *not_found: str):
    """A cleanup running `undo()` where a failed delete raises; only `not_found` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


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
