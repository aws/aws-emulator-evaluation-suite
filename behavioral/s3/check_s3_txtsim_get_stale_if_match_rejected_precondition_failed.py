"""s3-txtsim-get-stale-if-match-rejected-precondition-failed."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-txtsim-get-stale-if-match-rejected-precondition-failed"
GROUP = "objects"
SERVICES = ["s3"]

FIRST = b"Production data for e-commerce system"
SECOND = b"Archived records from 2021 migration"

_PRECONDITION_FAILED = "PreconditionFailed"
_PRECONDITION_MSG = "At least one of the pre-conditions you specified did not hold"
_NO_SUCH_KEY = "NoSuchKey"
_NO_SUCH_KEY_MSG = "The specified key does not exist."


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetObject conditioned on IfMatch=<a superseded ETag> is PreconditionFailed; once the key is
    deleted outright the SAME IfMatch is NoSuchKey instead, so a reader pinning an ETag can tell
    "it changed" apart from "it is gone" -- and restoring the key makes the call succeed again.
    """
    name = _make_bucket(ctx, ctx.unique_name("sim2real-txtsim-") + "-prod")
    s3 = _s3(ctx)
    key = "prod_data.txt"
    stale = s3.put_object(Bucket=name, Key=key, Body=FIRST)["ETag"]
    current = s3.put_object(Bucket=name, Key=key, Body=SECOND)["ETag"]
    assert stale != current, f"two different bodies must have two ETags; both are {stale!r}"

    # Positive control before any break: the current ETag is honoured.
    got = s3.get_object(Bucket=name, Key=key, IfMatch=current)["Body"].read()
    assert got == SECOND, f"control: IfMatch on the current ETag must return {SECOND!r}; got {got!r}"

    err = _error(lambda: s3.get_object(Bucket=name, Key=key, IfMatch=stale))
    assert err == (_PRECONDITION_FAILED, _PRECONDITION_MSG), (
        f"IfMatch on a superseded ETag must be {(_PRECONDITION_FAILED, _PRECONDITION_MSG)!r}; "
        f"got {err!r}"
    )

    # Break exactly one thing: delete the key outright instead of overwriting it again.
    deleted = s3.delete_object(Bucket=name, Key=key)
    assert deleted.get("DeleteMarker") is True, (
        f"the bucket is versioned, so deleting the key must create a delete marker; got {deleted!r}"
    )
    err = _error(lambda: s3.get_object(Bucket=name, Key=key, IfMatch=current))
    assert err == (_NO_SUCH_KEY, _NO_SUCH_KEY_MSG), (
        f"IfMatch on the still-current ETag over a delete marker must be "
        f"{(_NO_SUCH_KEY, _NO_SUCH_KEY_MSG)!r}, not {_PRECONDITION_FAILED!r} -- the key's absence "
        f"is resolved before any precondition is evaluated; got {err!r}"
    )

    # Restore: re-putting the identical bytes reproduces the same ETag, and the identical IfMatch
    # call that just failed succeeds again.
    restored = s3.put_object(Bucket=name, Key=key, Body=SECOND)["ETag"]
    assert restored == current, (
        f"re-putting the identical bytes onto an SSE-S3 bucket must reproduce the same ETag; got "
        f"{restored!r}, want {current!r}"
    )
    got = s3.get_object(Bucket=name, Key=key, IfMatch=restored)["Body"].read()
    assert got == SECOND, f"restore: IfMatch on the restored ETag must return {SECOND!r}; got {got!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _s3(ctx, region=None):
    return ctx.client("s3", region=region) if region else ctx.client("s3")


def _make_bucket(ctx, name: str, *, region=None, harden=True) -> str:
    """Create `name` in `region` (default: the check's region)
    -- versioned, SSE-S3 by default, all public access blocked -- and register its purge FIRST.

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
    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        return False
    return True


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every version and delete marker, then the bucket; a failed delete raises."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
