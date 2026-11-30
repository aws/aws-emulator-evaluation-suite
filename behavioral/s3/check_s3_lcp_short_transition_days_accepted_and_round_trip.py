"""s3-lcp-short-transition-days-accepted-and-round-trip."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-short-transition-days-accepted-and-round-trip"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_RULES = [
    {"ID": "ia-1", "Status": "Enabled", "Filter": {"Prefix": "ia/"},
     "Transitions": [{"Days": 1, "StorageClass": "STANDARD_IA"}]},
    {"ID": "onezone-5", "Status": "Enabled", "Filter": {"Prefix": "oz/"},
     "Transitions": [{"Days": 5, "StorageClass": "ONEZONE_IA"}]},
    {"ID": "glacier-0", "Status": "Enabled", "Filter": {"Prefix": "gl/"},
     "Transitions": [{"Days": 0, "StorageClass": "GLACIER"}]},
]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutBucketLifecycleConfiguration accepts transitions to STANDARD_IA after 1 day, ONEZONE_IA after
    5 and GLACIER after 0, and GetBucketLifecycleConfiguration returns them exactly: S3 enforces no
    30-day floor for these classes."""
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _RULES})
    read = _settled(lambda: _lifecycle(s3, bucket),
                    lambda r: _rule_ids(r) == ["ia-1", "onezone-5", "glacier-0"],
                    description=f"the short-transition configuration on {bucket}")
    got = [r["Transitions"] for r in read["Rules"]]
    want = [r["Transitions"] for r in _RULES]
    assert got == want, f"the transitions read back as {got!r}, declared {want!r}"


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
    """Delete every object VERSION and delete marker, then the bucket; raise unless already gone."""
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
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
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
