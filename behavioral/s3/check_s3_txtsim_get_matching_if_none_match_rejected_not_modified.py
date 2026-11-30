"""s3-txtsim-get-matching-if-none-match-rejected-not-modified."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-txtsim-get-matching-if-none-match-rejected-not-modified"
GROUP = "objects"
SERVICES = ["s3"]

BODY = b"sample text file uploaded to S3."


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A GetObject conditioned on IfNoneMatch=<the current ETag> is refused with 304 Not Modified
    even when the request also carries a Range, so the ETag decides and a non-matching one is
    what unlocks the ranged bytes rather than the Range header on its own.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-target")
    s3 = _s3(ctx)
    etag = s3.put_object(Bucket=name, Key="dev_data.txt", Body=BODY)["ETag"]

    code = _error_code(lambda: s3.get_object(
        Bucket=name, Key="dev_data.txt", IfNoneMatch=etag, Range="bytes=0-9"))
    assert code == "304", (
        f"IfNoneMatch on the current ETag plus a Range header returned {code!r}; real S3 still "
        f"answers 304, Range or not"
    )

    fresh = s3.get_object(
        Bucket=name, Key="dev_data.txt",
        IfNoneMatch='"0123456789abcdef0123456789abcdef"', Range="bytes=0-9")
    got = (fresh["ResponseMetadata"]["HTTPStatusCode"], fresh["Body"].read(), fresh.get("ETag"))
    assert got == (206, BODY[:10], etag), (
        f"control: a non-matching IfNoneMatch must honour the Range and answer 206 with the first "
        f"10 bytes of {BODY!r} and ETag {etag!r}; got {got!r}"
    )


class _UnexpectedSuccess(Exception):
    """The call under test did not raise. Never confusable with an error code."""


def _error_code(fn) -> str:
    """The ClientError code fn() raises. Raises if it unexpectedly SUCCEEDS."""
    return _error_response(fn).get("Error", {}).get("Code")


def _error_response(fn) -> dict:
    """The whole parsed error response fn() raises (headers included). Raises on success."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response
    raise _UnexpectedSuccess(
        "the call under test succeeded; real AWS rejects it, so accepting it is the finding"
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
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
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
    """Delete every version and delete marker, then the bucket; anything but NoSuchBucket raises."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
