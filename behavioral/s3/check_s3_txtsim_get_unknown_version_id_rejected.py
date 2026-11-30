"""s3-txtsim-get-unknown-version-id-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-txtsim-get-unknown-version-id-rejected"
GROUP = "objects"
SERVICES = ["s3"]

BODY = b"sample text file uploaded to S3."

#: The exact message S3 returns for a well-formed VersionId it never issued.
_NO_SUCH_VERSION_MSG = "The specified version does not exist."


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetObject with VersionId='null' on a bucket versioned before its first write is NoSuchVersion,
    since 'null' was never issued, while the version id the PUT returned still reads back the body.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-target")
    s3 = _s3(ctx)
    vid = s3.put_object(Bucket=name, Key="dev_data.txt", Body=BODY)["VersionId"]

    code, message = _rejection(lambda: s3.get_object(Bucket=name, Key="dev_data.txt", VersionId="null"))
    assert code == "NoSuchVersion", (
        f"GetObject with VersionId='null' (never issued on a bucket versioned before its first write) "
        f"returned {code!r}; real S3 returns NoSuchVersion"
    )
    assert message == _NO_SUCH_VERSION_MSG, (
        f"NoSuchVersion must carry S3's own message {_NO_SUCH_VERSION_MSG!r}; got {message!r}"
    )
    got = s3.get_object(Bucket=name, Key="dev_data.txt", VersionId=vid)["Body"].read()
    assert got == BODY, f"control: the issued version {vid!r} must read back {BODY!r}; got {got!r}"


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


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
    """Delete every version and delete marker, then the bucket; raise on any failure but
    the bucket already being gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise RuntimeError(f"could not purge bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
