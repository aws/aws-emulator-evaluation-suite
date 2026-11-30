"""lifecycle-size-filter-with-expired-delete-marker-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-size-filter-with-expired-delete-marker-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_SIZED_EXPIRY = {
    "ID": "expire-large",
    "Status": "Enabled",
    "Filter": {"ObjectSizeGreaterThan": 2048},
    "Expiration": {"Days": 30},
}
_SIZED_MARKER = {
    "ID": "markers-large",
    "Status": "Enabled",
    "Filter": {"ObjectSizeGreaterThan": 2048},
    "Expiration": {"ExpiredObjectDeleteMarker": True},
}
_PREFIXED_MARKER = {
    "ID": "markers-under-prefix",
    "Status": "Enabled",
    "Filter": {"Prefix": "archive/"},
    "Expiration": {"ExpiredObjectDeleteMarker": True},
}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _location(ctx, bucket: str) -> dict:
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return kwargs


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _rule_ids_settle(ctx, s3, bucket: str, want: list[str]) -> dict:
    """Poll until the stored rule ids equal ``want`` and return that read's rules by id."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            rules = []
        got = [r["ID"] for r in rules]
        if got == want:
            return {r["ID"]: r for r in rules}
        if time.monotonic() > deadline:
            raise AssertionError(f"stored lifecycle rules {got!r} never became {want!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule pairing an object-size filter with expired-delete-marker cleanup is
    refused and the stored configuration is kept; the same action under a prefix is accepted."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lc-sizemarker-")
    s3.create_bucket(**_location(ctx, bucket))
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SIZED_EXPIRY]}
    )
    _rule_ids_settle(ctx, s3, bucket, ["expire-large"])

    code, message = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SIZED_EXPIRY, _SIZED_MARKER]}
    ))
    assert (code, message) == (
        "InvalidRequest", "ExpiredObjectDeleteMarker cannot be specified with Object Size."
    ), (
        f"size filter with ExpiredObjectDeleteMarker answered {(code, message)!r}"
    )
    stored = _rule_ids_settle(ctx, s3, bucket, ["expire-large"])
    assert stored["expire-large"]["Expiration"] == {"Days": 30}, (
        f"refused put left the kept rule's Expiration as {stored['expire-large']['Expiration']!r}"
    )

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_SIZED_EXPIRY, _PREFIXED_MARKER]}
    )
    rules = _rule_ids_settle(ctx, s3, bucket, ["expire-large", "markers-under-prefix"])
    marker = rules["markers-under-prefix"]
    assert marker["Expiration"] == {"ExpiredObjectDeleteMarker": True}, (
        f"accepted marker rule stored Expiration {marker['Expiration']!r}"
    )
    assert marker["Filter"] == {"Prefix": "archive/"}, f"accepted marker rule Filter {marker['Filter']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
