"""lifecycle-size-filter-with-abort-incomplete-upload-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-size-filter-with-abort-incomplete-upload-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _rule(rule_id: str, flt: dict, action: dict) -> dict:
    return {"ID": rule_id, "Status": "Enabled", "Filter": flt, **action}


_ABORT = {"AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}}
_SMALL_EXPIRY = _rule("expire-small", {"ObjectSizeLessThan": 1048576}, {"Expiration": {"Days": 45}})
_SMALL_ABORT = _rule("abort-small", {"ObjectSizeLessThan": 1048576}, _ABORT)
_PREFIX_ABORT = _rule("abort-under-prefix", {"Prefix": "uploads/"}, _ABORT)


def _location(ctx, bucket: str) -> dict:
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return kwargs


def _remove_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error_of(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _stored_rules(ctx, s3, bucket: str, ids: list[str]) -> dict:
    """Read the lifecycle rules until their ids are ``ids``, polling for convergence."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            rules = []
        if [r["ID"] for r in rules] == ids:
            return {r["ID"]: r for r in rules}
        if time.monotonic() > deadline:
            raise AssertionError(f"lifecycle rule ids {[r['ID'] for r in rules]!r}, wanted {ids!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An object-size filter on an AbortIncompleteMultipartUpload rule is refused and the stored
    rules are kept; the same abort action under a key prefix is accepted and read back."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lc-sizeabort-")
    s3.create_bucket(**_location(ctx, bucket))
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SMALL_EXPIRY]}
    )
    _stored_rules(ctx, s3, bucket, ["expire-small"])

    got = _error_of(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SMALL_EXPIRY, _SMALL_ABORT]}
    ))
    assert got == (
        "InvalidRequest", "AbortIncompleteMultipartUpload cannot be specified with Object Size."
    ), (
        f"size filter on an abort-incomplete-upload rule answered {got!r}"
    )
    kept = _stored_rules(ctx, s3, bucket, ["expire-small"])
    assert kept["expire-small"]["Filter"] == {"ObjectSizeLessThan": 1048576}, (
        f"kept rule's filter is {kept['expire-small']['Filter']!r}"
    )

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SMALL_EXPIRY, _PREFIX_ABORT]}
    )
    stored = _stored_rules(ctx, s3, bucket, ["expire-small", "abort-under-prefix"])
    abort = stored["abort-under-prefix"]
    assert abort.get("AbortIncompleteMultipartUpload") == {"DaysAfterInitiation": 3}, (
        f"accepted abort rule stored {abort.get('AbortIncompleteMultipartUpload')!r}"
    )
    assert abort["Filter"] == {"Prefix": "uploads/"}, f"accepted abort rule Filter {abort['Filter']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
