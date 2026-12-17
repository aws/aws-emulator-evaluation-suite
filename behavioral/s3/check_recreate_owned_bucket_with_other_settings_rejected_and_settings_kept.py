"""recreate-owned-bucket-with-other-settings-rejected-and-settings-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreate-owned-bucket-with-other-settings-rejected-and-settings-kept"
GROUP = "bucket-create"
SERVICES = ["s3"]

_OWNED = "Your previous request to create the named bucket succeeded and you already own it."
_NO_LOCK = "Object Lock configuration does not exist for this bucket"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_args(ctx, bucket: str, **extra) -> dict:
    args = {"Bucket": bucket, **extra}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    return args


def _ownership(s3, bucket: str) -> str:
    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    return rules[0]["ObjectOwnership"]


def _lock_state(s3, bucket: str) -> tuple:
    """(Code, Message) GetObjectLockConfiguration answers, or the stored lock state."""
    try:
        cfg = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "configured", cfg.get("ObjectLockEnabled")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Outside us-east-1, re-creating a bucket this account owns while asking for ObjectWriter
    ownership and Object Lock is BucketAlreadyOwnedByYou and leaves the bucket's ownership, lock
    and versioning state as they were.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-recr-")
    s3.create_bucket(**_create_args(ctx, bucket))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    control = ctx.unique_name("sim2real-recr-")
    s3.create_bucket(**_create_args(ctx, control, ObjectOwnership="ObjectWriter",
                                    ObjectLockEnabledForBucket=True))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=control), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=control,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    assert _ownership(s3, control) == "ObjectWriter", (
        f"a new bucket created with ObjectWriter must read it back, got {_ownership(s3, control)!r}"
    )
    lock = _lock_state(s3, control)
    assert lock == ("configured", "Enabled"), (
        f"a new bucket created with Object Lock must have it enabled, got {lock!r}"
    )
    control_versioning = s3.get_bucket_versioning(Bucket=control).get("Status")
    assert control_versioning == "Enabled", (
        f"a new bucket created with Object Lock must have versioning enabled, "
        f"got {control_versioning!r}"
    )

    before = _ownership(s3, bucket)
    assert before == "BucketOwnerEnforced", (
        f"a bucket created without ownership settings must be BucketOwnerEnforced, got {before!r}"
    )
    lock = _lock_state(s3, bucket)
    assert lock == ("ObjectLockConfigurationNotFoundError", _NO_LOCK), (
        f"a bucket created without Object Lock must have none, got {lock!r}"
    )

    recreate = _create_args(ctx, bucket, ObjectOwnership="ObjectWriter",
                            ObjectLockEnabledForBucket=True)
    refused = _refusal(lambda: s3.create_bucket(**recreate))
    assert refused == ("BucketAlreadyOwnedByYou", _OWNED), (
        f"re-creating an owned bucket must be BucketAlreadyOwnedByYou, got {refused!r}"
    )

    after = _ownership(s3, bucket)
    assert after == "BucketOwnerEnforced", (
        f"the re-create must not apply its ObjectWriter ownership, bucket reads {after!r}"
    )
    lock = _lock_state(s3, bucket)
    assert lock == ("ObjectLockConfigurationNotFoundError", _NO_LOCK), (
        f"the re-create must not enable Object Lock, got {lock!r}"
    )
    versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert versioning is None, (
        f"the re-create must not enable versioning as Object Lock would, got {versioning!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
