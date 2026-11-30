"""object-lock-default-retention-of-zero-days-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-default-retention-of-zero-days-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_EXPECTED = (
    "InvalidArgument",
    "Default retention period must be a positive integer value.",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the configuration to be refused, but it was stored: {result!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Delete every version (bypassing governance) and then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _config(days: int) -> dict:
    return {"ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": days}}}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A default retention of zero days is refused and new uploads stay unlocked; one day is
    accepted and the next upload inherits a governance lock about a day long.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lockzero-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _clear_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    got = _refusal(lambda: s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration=_config(0)))
    assert got == _EXPECTED, f"a zero-day default retention gave {got!r}, expected {_EXPECTED!r}"

    stored = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert stored == {"ObjectLockEnabled": "Enabled"}, (
        f"after the refusal the bucket's lock configuration reads {stored!r}"
    )
    plain = s3.put_object(Bucket=bucket, Key="before.txt", Body=b"unlocked")
    head = s3.head_object(Bucket=bucket, Key="before.txt", VersionId=plain["VersionId"])
    assert "ObjectLockMode" not in head, (
        f"an upload after the refused rule is locked with {head.get('ObjectLockMode')!r}"
    )

    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=_config(1))
    stored = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert stored == _config(1), f"the one-day rule reads back as {stored!r}"

    start = datetime.datetime.now(datetime.timezone.utc)
    locked = s3.put_object(Bucket=bucket, Key="after.txt", Body=b"locked")
    end = datetime.datetime.now(datetime.timezone.utc)
    head = s3.head_object(Bucket=bucket, Key="after.txt", VersionId=locked["VersionId"])
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"an upload under the one-day rule carries mode {head.get('ObjectLockMode')!r}"
    )
    until = head["ObjectLockRetainUntilDate"]
    low = start + datetime.timedelta(days=1) - datetime.timedelta(minutes=5)
    high = end + datetime.timedelta(days=1) + datetime.timedelta(minutes=5)
    assert low <= until <= high, f"retain-until {until!r} is not one day after the upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
