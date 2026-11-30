"""aws-cli-lists-the-same-subdirectories-as-the-sdk."""

from __future__ import annotations

import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "aws-cli-lists-the-same-subdirectories-as-the-sdk"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

_SEED = ("documents/sample.txt", "media/a.jpg", "readme.txt")


def _aws(ctx, *args) -> str:
    r = subprocess.run(["aws", *args, "--region", ctx.region],
                       env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, f"aws {' '.join(args[:2])} failed: {r.stderr[-400:]}"
    return r.stdout


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The AWS CLI's own request and output handling derive the same subdirectory set as the SDK's.

    `s3api list-objects-v2`'s JMESPath text output and `aws s3 ls`'s `PRE` rendering each build on their own request and response handling, so a parsing or formatting drift from boto3 is caught here.
    """
    require_tools("aws")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key in _SEED:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")
    sdk = _prefixes(s3.list_objects_v2(Bucket=bucket, Delimiter="/"))
    assert sdk == ["documents/", "media/"], f"the SDK derived {sdk!r}"

    text = _aws(ctx, "s3api", "list-objects-v2", "--bucket", bucket, "--delimiter", "/",
                "--query", "CommonPrefixes[].Prefix", "--output", "text")
    assert text.split() == sdk, f"the AWS CLI printed {text!r}, the SDK derived {sdk!r}"

    ls = _aws(ctx, "s3", "ls", f"s3://{bucket}/")
    pre = [line.split()[-1] for line in ls.splitlines() if line.split()[:1] == ["PRE"]]
    files = [line.split()[-1] for line in ls.splitlines() if line.strip() and line.split()[:1] != ["PRE"]]
    assert pre == sdk, f"`aws s3 ls` listed PRE entries {pre!r}, the SDK derived {sdk!r}\n{ls}"
    assert files == ["readme.txt"], f"`aws s3 ls` listed root files {files!r}\n{ls}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _keys(resp: dict) -> list[str]:
    """The object keys of one listing page, in the order the service returned them."""
    return [o["Key"] for o in resp.get("Contents") or []]


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object VERSION and delete marker, then the bucket.

    Versions matter here: these buckets are versioned like the estate's, and a bucket holding only
    noncurrent versions still refuses DeleteBucket with BucketNotEmpty. A failed delete raises
    rather than being swallowed, so a leak is never recorded as clean.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                assert not resp.get("Errors"), f"DeleteObjects reported {resp.get('Errors')!r}"
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return  # the check already deleted it
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
