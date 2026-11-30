"""object-lock-on-suspended-versioning-bucket-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-on-suspended-versioning-bucket-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_LOCK_ON = {"ObjectLockEnabled": "Enabled"}
_NEEDS_ENABLED = "Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration"
_NO_LOCK = "Object Lock configuration does not exist for this bucket"
_LOCK_PINS_VERSIONING = (
    "An Object Lock configuration is present on this bucket, so the versioning state cannot be changed."
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket; only NoSuchBucket means gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket whose versioning was enabled and then suspended refuses Object Lock until versioning
    is Enabled again; once Object Lock is on, the bucket refuses to suspend versioning.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-olsusp-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Suspended", f"versioning should read Suspended before the lock, got {status!r}"

    got = _refusal(lambda: s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration=_LOCK_ON))
    assert got == ("InvalidBucketState", _NEEDS_ENABLED), (
        f"Object Lock on a Suspended-versioning bucket was answered {got!r}"
    )
    absent = _refusal(lambda: s3.get_object_lock_configuration(Bucket=bucket))
    assert absent == ("ObjectLockConfigurationNotFoundError", _NO_LOCK), (
        f"the refused lock left a readable configuration: {absent!r}"
    )

    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=_LOCK_ON)
    lock = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert lock.get("ObjectLockEnabled") == "Enabled", (
        f"after re-enabling versioning the lock should apply, read back {lock!r}"
    )

    suspend = _refusal(lambda: s3.put_bucket_versioning(
        Bucket=bucket, VersioningConfiguration={"Status": "Suspended"}))
    assert suspend == ("InvalidBucketState", _LOCK_PINS_VERSIONING), (
        f"suspending versioning under Object Lock was answered {suspend!r}"
    )
    after = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert after == "Enabled", f"the refused suspend changed versioning to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
