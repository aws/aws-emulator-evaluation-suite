"""s3-lcp-cli-exit-status-classifies-buckets-with-and-without-a-policy."""

from __future__ import annotations

import json
import subprocess
import sys
import time

from fidelity_tests_runner import require_tools
from behavioral_harness import tags

CHECK = "s3-lcp-cli-exit-status-classifies-buckets-with-and-without-a-policy"
GROUP = "lifecycle-cli"
SERVICES = ["s3"]

_RULES = [{"ID": "keep-90", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 90}}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws s3api get-bucket-lifecycle-configuration` exits 0 printing the rules for a bucket with a
    lifecycle policy, and exits 254 naming NoSuchLifecycleConfiguration for a bucket without one."""
    require_tools("aws")
    s3 = ctx.client("s3")
    with_policy = _make_bucket(ctx)
    without = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=with_policy, LifecycleConfiguration={"Rules": _RULES})
    _settled(lambda: _lifecycle(s3, with_policy), lambda r: _rule_ids(r) == ["keep-90"],
             description=f"the configuration on {with_policy}")

    def cli(bucket):
        return subprocess.run(
            ["aws", "s3api", "get-bucket-lifecycle-configuration", "--bucket", bucket,
             "--region", ctx.region, "--output", "json"],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)

    yes = cli(with_policy)
    assert yes.returncode == 0, f"the CLI exited {yes.returncode!r} for a bucket with a policy: {yes.stderr!r}"
    body = json.loads(yes.stdout)
    assert [r["ID"] for r in body["Rules"]] == ["keep-90"], f"the CLI printed rules {body.get('Rules')!r}"

    no = cli(without)
    assert no.returncode == 254, (
        f"the CLI exited {no.returncode!r} for a bucket with no policy, expected 254 (a service error): "
        f"{no.stderr!r}"
    )
    assert "NoSuchLifecycleConfiguration" in no.stderr, (
        f"the CLI's error does not name NoSuchLifecycleConfiguration: {no.stderr!r}"
    )



def _make_bucket(ctx, prefix: str = "sim2real-lcp-", *, versioned: bool = False) -> str:
    """Create a bucket under a minted name and register its teardown BEFORE anything else runs."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket REFUSES a LocationConstraint there; the bucket
    # is always created in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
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


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _settled(probe, predicate, *, description: str, timeout_s: float = 90.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` consecutive reads satisfy predicate; return the last read.
    Lifecycle reads are eventually consistent and not monotonic: after a PUT or DELETE they can
    alternate between the new value and an older one, so one matching read is not convergence."""
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
