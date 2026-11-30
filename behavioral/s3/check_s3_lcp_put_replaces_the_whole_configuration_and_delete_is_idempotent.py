"""s3-lcp-put-replaces-the-whole-configuration-and-delete-is-idempotent."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-put-replaces-the-whole-configuration-and-delete-is-idempotent"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_FIRST = [
    {"ID": "a1", "Status": "Enabled", "Filter": {"Prefix": "a/"}, "Expiration": {"Days": 10}},
    {"ID": "a2", "Status": "Enabled", "Filter": {"Prefix": "b/"}, "Expiration": {"Days": 20}},
]
_SECOND = [{"ID": "b1", "Status": "Enabled", "Filter": {"Prefix": "c/"}, "Expiration": {"Days": 30}}]
_RESTORED = [{"ID": "c1", "Status": "Enabled", "Filter": {"Prefix": "d/"}, "Expiration": {"Days": 5}}]

_NO_LIFECYCLE_MESSAGE = "The lifecycle configuration does not exist"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second PUT replaces the configuration rather than merging it, and DELETE is idempotent.

    A bucket "has a lifecycle policy" exactly while GET answers; PUT and DELETE are its only
    transitions, and a PUT after DELETE must restore that state from scratch, not from a ghost.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _FIRST})
    _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["a1", "a2"],
             description=f"the first configuration on {bucket}")

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _SECOND})
    read = _settled(lambda: _lifecycle(s3, bucket), lambda r: _is_config(r) and "b1" in _rule_ids(r),
                    description=f"the replacing configuration on {bucket}")
    assert _rule_ids(read) == ["b1"], (
        f"after the second PUT the bucket holds rules {_rule_ids(read)!r}; PUT replaces, it does not merge"
    )

    resp = s3.delete_bucket_lifecycle(Bucket=bucket)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteBucketLifecycle answered HTTP {resp['ResponseMetadata']['HTTPStatusCode']!r}, expected 204"
    )
    gone = _settled(lambda: _lifecycle(s3, bucket), lambda r: r == "NoSuchLifecycleConfiguration",
                    description=f"the deleted configuration on {bucket}")
    assert gone == "NoSuchLifecycleConfiguration", f"GET after DELETE answered {gone!r}"
    message = _error_message(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert message == _NO_LIFECYCLE_MESSAGE, (
        f"GET after DELETE must refuse NoSuchLifecycleConfiguration with message "
        f"{_NO_LIFECYCLE_MESSAGE!r}; got {message!r}"
    )

    again = s3.delete_bucket_lifecycle(Bucket=bucket)
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"a second DeleteBucketLifecycle answered HTTP {again['ResponseMetadata']['HTTPStatusCode']!r}; "
        f"deleting an absent configuration is a no-op success"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _RESTORED})
    restored = _settled(lambda: _lifecycle(s3, bucket), lambda r: _rule_ids(r) == ["c1"],
                        description=f"the restored configuration on {bucket}")
    assert restored["Rules"] == _RESTORED, (
        f"a PUT after DELETE must restore cleanly with no ghost rule from the deleted configuration; "
        f"read {restored['Rules']!r}"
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
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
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


def _error_message(fn) -> str:
    """The AWS error message fn() raises; raises AssertionError when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error message")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
