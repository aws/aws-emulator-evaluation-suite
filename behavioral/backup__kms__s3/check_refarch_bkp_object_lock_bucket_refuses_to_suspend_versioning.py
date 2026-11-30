"""refarch-bkp-object-lock-bucket-refuses-to-suspend-versioning."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-bkp-object-lock-bucket-refuses-to-suspend-versioning"
GROUP = "server-side"
SERVICES = ["s3"]

_SUSPEND = {"Status": "Suspended"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket created with Object Lock is versioned from birth and refuses to suspend versioning
    with InvalidBucketState, while a twin bucket without Object Lock suspends normally, so the
    versioning a backed-up bucket depends on cannot be switched off under a lock.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    locked = _bucket(ctx, s3, ObjectLockEnabledForBucket=True)
    plain = _bucket(ctx, s3)

    lock = s3.get_object_lock_configuration(Bucket=locked)["ObjectLockConfiguration"]
    assert lock["ObjectLockEnabled"] == "Enabled", (
        f"the bucket was created with Object Lock, GetObjectLockConfiguration says {lock!r}"
    )
    status = _poll(lambda: s3.get_bucket_versioning(Bucket=locked).get("Status"),
                   lambda st: st == "Enabled", description=f"{locked} reports versioning Enabled")
    assert status == "Enabled", f"an Object Lock bucket must be versioned, Status is {status!r}"

    # Positive control: the twin without Object Lock enables and then suspends versioning.
    s3.put_bucket_versioning(Bucket=plain, VersioningConfiguration={"Status": "Enabled"})
    _poll(lambda: s3.get_bucket_versioning(Bucket=plain).get("Status"),
          lambda st: st == "Enabled", description=f"{plain} reports versioning Enabled")
    s3.put_bucket_versioning(Bucket=plain, VersioningConfiguration=_SUSPEND)
    twin = _poll(lambda: s3.get_bucket_versioning(Bucket=plain).get("Status"),
                 lambda st: st == "Suspended", description=f"{plain} reports versioning Suspended")
    assert twin == "Suspended", f"the twin bucket must suspend versioning, Status is {twin!r}"

    got = _error(lambda: s3.put_bucket_versioning(Bucket=locked,
                                                  VersioningConfiguration=_SUSPEND))
    assert got == ("InvalidBucketState",
                   "An Object Lock configuration is present on this bucket, so the versioning "
                   "state cannot be changed."), (
        f"suspending versioning on an Object Lock bucket was answered {got!r}"
    )
    after = s3.get_bucket_versioning(Bucket=locked).get("Status")
    assert after == "Enabled", f"the refused suspend changed versioning Status to {after!r}"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where real AWS refuses it")


def _bucket(ctx, s3, **extra) -> str:
    """A tagged bucket in ctx.region; its teardown removes every version and raises on failure."""
    name = ctx.unique_name("sim2real-bkp-bucket-")
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned legacy default: it alone rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, name: str) -> None:
    """Delete every object version and delete marker, then the bucket; NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
