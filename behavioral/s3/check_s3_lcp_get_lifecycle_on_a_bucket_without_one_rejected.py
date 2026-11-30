"""s3-lcp-get-lifecycle-on-a-bucket-without-one-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-get-lifecycle-on-a-bucket-without-one-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_RULES = [{"ID": "control", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 30}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketLifecycleConfiguration answers NoSuchLifecycleConfiguration (404) for a bucket that
    exists but was never configured, and NoSuchBucket for one that was never created -- distinct
    codes a caller tells apart. A sibling with a live configuration pins the refusal to state, not API.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    control = _make_bucket(ctx)
    bare = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=control, LifecycleConfiguration={"Rules": _RULES})
    read = _settled(lambda: _lifecycle(s3, control), lambda r: _rule_ids(r) == ["control"],
                    description=f"the control configuration on {control}")
    assert read["Rules"][0]["Expiration"] == {"Days": 30}, f"control rule reads {read['Rules']!r}"

    try:
        s3.get_bucket_lifecycle_configuration(Bucket=bare)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError(f"GET on {bare!r}, which never had a lifecycle configuration, succeeded")
    assert got == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"GET on an existing, unconfigured bucket: expected NoSuchLifecycleConfiguration with its "
        f"known message, got {got!r}"
    )
    assert status == 404, f"NoSuchLifecycleConfiguration arrived with HTTP {status!r}, expected 404"
    s3.head_bucket(Bucket=bare)  # the bucket itself exists; the refusal is about its configuration

    ghost = ctx.unique_name("sim2real-lcp-ghost-")
    try:
        s3.get_bucket_lifecycle_configuration(Bucket=ghost)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"GET on {ghost!r}, which was never created, succeeded")
    assert got == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"GET on a bucket that was never created: expected NoSuchBucket, not the configuration's "
        f"own not-found code, got {got!r}"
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
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
    """Poll until `streak` CONSECUTIVE reads satisfy predicate; return the last read.

    A bucket's lifecycle configuration is eventually consistent, and not monotonically: measured on
    real AWS, reads taken in the seconds after a PUT or a DELETE alternate between the new value and
    an OLDER one (one read after a delete returned the configuration from two PUTs earlier). A
    single matching read is therefore not convergence; a run of them is.
    """
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
