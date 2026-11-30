"""s3-lcp-expiration-of-zero-days-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-expiration-of-zero-days-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]


#: Two independent valid rules: the baseline a mixed-document PUT must leave untouched.
_CONTROL = [
    {"ID": "keep-a", "Status": "Enabled", "Filter": {"Prefix": "keep-a/"}, "Expiration": {"Days": 30}},
    {"ID": "keep-b", "Status": "Enabled", "Filter": {"Prefix": "keep-b/"}, "Expiration": {"Days": 60}},
]

#: One rule carried over unchanged from _CONTROL, one broken: Expiration.Days=0.
_MIXED = [_CONTROL[0], {"ID": "zero", "Status": "Enabled", "Filter": {"Prefix": "zero/"}, "Expiration": {"Days": 0}}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A document mixing a valid rule with Expiration.Days=0 is refused InvalidArgument, whole.

    The valid rule inside the rejected document does not land either: the PUT is applied
    atomically, so the bucket keeps its untouched prior configuration, not a partial merge.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    # Positive control: a valid two-rule configuration lands and settles, so the refusal below is
    # about the one broken rule and not about the bucket, the API, or a single-rule special case.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _rule_ids(r) == sorted(x["ID"] for x in _CONTROL),
                      description=f"the control configuration on {bucket}")

    code, message = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _MIXED}))
    assert (code, message) == (
        "InvalidArgument", "'Days' for Expiration action must be a positive integer",
    ), f"expected (InvalidArgument, \"'Days' for Expiration action must be a positive integer\"), got {(code, message)!r}"

    # Effect absent: neither the broken rule NOR the one valid rule carried in the same rejected
    # document landed -- the whole PUT was refused, not merged or partially applied.
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused mixed write", streak=3)
    assert after["Rules"] == before["Rules"], (
        f"the refused PUT changed the bucket's rules from {before['Rules']!r} to {after['Rules']!r}"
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return sorted(r.get("ID") for r in read["Rules"]) if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
