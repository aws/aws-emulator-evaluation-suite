"""s3-txtsim-cli-cp-to-stdout-matches-sdk-get."""

from __future__ import annotations

import time

from behavioral_harness import tags

import subprocess

from fidelity_tests_runner import require_tools

CHECK = "s3-txtsim-cli-cp-to-stdout-matches-sdk-get"
GROUP = "objects"
SERVICES = ["s3"]

BODY = b"sample text file uploaded to S3."


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """`list-objects-v2 --query "Contents[?ends_with(Key,'.txt')]|[0].Key"` must pick the lone
    .txt key over a sibling .csv, and the `aws s3 cp -` that follows — a HeadObject then a
    (possibly ranged) GET, not a GetObject — must agree with the SDK on both length and bytes.
    """
    require_tools("aws")
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-target")
    s3 = _s3(ctx)
    s3.put_object(Bucket=name, Key="notes.csv", Body=b"a,b\n1,2\n")
    s3.put_object(Bucket=name, Key="dev_data.txt", Body=BODY)
    env = ctx.subprocess_env()

    sel = subprocess.run(
        ["aws", "s3api", "list-objects-v2", "--bucket", name,
         "--query", "Contents[?ends_with(Key, '.txt')]|[0].Key", "--output", "text"],
        env=env, capture_output=True, text=True, timeout=120)
    assert sel.returncode == 0, f"aws s3api list-objects-v2 failed rc={sel.returncode}: {sel.stderr!r}"
    assert sel.stdout.strip() == "dev_data.txt", (
        f"the CLI's .txt selection must pick 'dev_data.txt' over the .csv; it printed {sel.stdout!r}"
    )

    head = s3.head_object(Bucket=name, Key="dev_data.txt")
    cp = subprocess.run(["aws", "s3", "cp", f"s3://{name}/dev_data.txt", "-"],
                        env=env, capture_output=True, timeout=120)
    assert cp.returncode == 0, f"aws s3 cp failed rc={cp.returncode}: {cp.stderr!r}"
    sdk = s3.get_object(Bucket=name, Key="dev_data.txt")["Body"].read()
    assert head["ContentLength"] == len(BODY) == len(cp.stdout) == len(sdk), (
        f"HeadObject's ContentLength ({head['ContentLength']}) must agree with the seeded size "
        f"({len(BODY)}), the CLI's streamed length ({len(cp.stdout)}) and the SDK's ({len(sdk)})"
    )
    assert cp.stdout == sdk == BODY, (
        f"the CLI and the SDK must both return the seeded bytes {BODY!r}; the CLI printed "
        f"{cp.stdout!r} and the SDK read {sdk!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _s3(ctx, region=None):
    return ctx.client("s3", region=region) if region else ctx.client("s3")


def _make_bucket(ctx, name: str, *, region=None, harden=True) -> str:
    """Create `name` in `region` (default: the check's region)
    — versioned, SSE-S3 by default, all public access blocked — and register its purge FIRST.

    us-east-1 is the one region whose CreateBucket takes NO LocationConstraint; every other region
    requires one naming itself.
    """
    region = region or ctx.region
    s3 = _s3(ctx, region)
    ctx.on_cleanup(lambda: _purge_bucket(s3, name))
    kwargs = {"Bucket": name}
    # region-pinned contract: us-east-1 is the one region whose CreateBucket omits the constraint.
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    _poll_until(lambda: _bucket_answers(s3, name), bool, timeout_s=60.0,
                description=f"bucket {name} answers HeadBucket")
    if harden:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    return name


def _bucket_answers(s3, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket. A failed delete raises."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return
        raise RuntimeError(f"could not purge bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
