"""s3-itc-cli-lexical-bucket-number-query-keeps-only-names-with-a-digit-after-the-stem."""

from __future__ import annotations

import json
import subprocess
import time
import sys

from behavioral_harness import tags
from fidelity_tests_runner import require_tools


CHECK = "s3-itc-cli-lexical-bucket-number-query-keeps-only-names-with-a-digit-after-the-stem"
GROUP = "itc-derivation-cli"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A list-buckets JMESPath lexical range (>= 'bucket0', < 'bucket:') keeps bucket1, bucket2 and
    bucket9z in name order and drops bucketlogs and bucket-old: it checks one character only.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-scn-itc-lex-")
    for suffix in ("bucket1", "bucket2", "bucketlogs", "bucket-old", "bucket9z"):
        name = f"{base}-{suffix}"
        kwargs = {"Bucket": name}
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))
    _poll(lambda: _bucket_names(s3, base + "-"), lambda got: len(got) >= 5,
          description=f"ListBuckets shows the five buckets under {base!r}")

    stem = f"{base}-bucket"
    query = (f"sort_by(Buckets[?starts_with(Name, '{stem}') && Name >= '{stem}0' && "
             f"Name < '{stem}:'], &Name)[].Name")
    out = _cli(ctx, "list-buckets", "--prefix", base + "-", "--query", query, "--output", "json")
    assert out.returncode == 0, f"list-buckets must exit 0; rc={out.returncode} stderr={out.stderr[-400:]!r}"
    got = json.loads(out.stdout)
    want = [f"{stem}1", f"{stem}2", f"{stem}9z"]
    assert got == want, f"the lexical range must keep exactly {want!r} in name order; got {got!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless NoSuchBucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket.
    """
    s3 = ctx.client("s3")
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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result); return it, or fail quoting the last result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket_names(s3, prefix: str) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken."""
    names: list[str] = []
    kwargs = {"Prefix": prefix}
    while True:
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names
        kwargs["ContinuationToken"] = token


def _cli(ctx, *argv: str) -> subprocess.CompletedProcess:
    """One `aws s3api` call with the harness's credentials and endpoint."""
    return subprocess.run(["aws", "s3api", *argv, "--region", ctx.region],
                          env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
