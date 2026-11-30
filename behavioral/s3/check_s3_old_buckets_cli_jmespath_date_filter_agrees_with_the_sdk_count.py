"""s3-old-buckets-cli-jmespath-date-filter-agrees-with-the-sdk-count."""

from __future__ import annotations

import datetime as dt
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3-old-buckets-cli-jmespath-date-filter-agrees-with-the-sdk-count"
GROUP = "cli-date-filter"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's JMESPath string comparison on CreationDate counts the same buckets as the SDK's
    datetime comparison, for a past cutoff (none of ours) and a future one (all of ours)."""
    require_tools("aws")
    tok = ctx.unique_name("sim2real-scn-oldb-cli-")
    region = _regional(ctx)
    made = [_new_bucket(ctx, f"{tok}-{i}", region, exact=True) for i in range(3)]
    east = ctx.client("s3", region="us-east-1")
    _poll(lambda: len(_list_all(east, Prefix=tok)), lambda n: n == 3, timeout_s=60.0,
          description="the three buckets list")

    def cli_count(cutoff: dt.datetime, *extra: str) -> int:
        # The CLI renders CreationDate in this shape and JMESPath compares it as a string.
        stamp = cutoff.strftime("%Y-%m-%dT%H:%M:%S+00:00")
        proc = subprocess.run(
            ["aws", "s3api", "list-buckets", "--region", "us-east-1", *extra,
             "--query", f"length(Buckets[?CreationDate < '{stamp}'])", "--output", "text"],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 0, f"aws s3api list-buckets failed ({proc.returncode}): {proc.stderr[-500:]!r}"
        out = proc.stdout.strip()
        assert out.isdigit(), f"the --query must print a bare integer; got {out!r}"
        return int(out)

    now = dt.datetime.now(dt.timezone.utc)
    past, future = now - dt.timedelta(days=1), now + dt.timedelta(days=1)
    assert cli_count(past, "--prefix", tok) == 0, "none of three fresh buckets may count as older than a day"
    n_future = cli_count(future, "--prefix", tok)
    assert n_future == len(made), f"a cutoff a day ahead must count all {len(made)} buckets; got {n_future}"

    cli_all = cli_count(past)
    sdk_all = sum(1 for b in _list_all(east) if b["CreationDate"] < past)
    assert cli_all == sdk_all, (
        f"the CLI string comparison and the SDK datetime comparison must agree on the account-wide old "
        f"count at one cutoff: CLI {cli_all}, SDK {sdk_all}"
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
