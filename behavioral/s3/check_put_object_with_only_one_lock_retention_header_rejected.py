"""put-object-with-only-one-lock-retention-header-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-with-only-one-lock-retention-header-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"
_BODY = b"retained ledger entry\n"
_BOTH_REQUIRED = (
    "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied"
)


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the upload was expected to be refused but succeeded: {result!r}")


def _versions_of(s3, bucket: str, key: str) -> list:
    """Every version id and delete-marker id stored under ``key``."""
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            if entry["Key"] == key:
                found.append(entry["VersionId"])
    return found


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every version (lifting governance retention) and then the bucket."""
    try:
        pages = list(s3.get_paginator("list_object_versions").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                             BypassGovernanceRetention=True)
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An upload naming a lock mode without a retain-until date, or the reverse, is refused and
    stores nothing; the same upload naming both stores the object under that retention.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lockhdr-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    lock = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert lock.get("ObjectLockEnabled") == "Enabled" and "Rule" not in lock, (
        f"a bucket created with Object Lock should be enabled with no default rule, got {lock!r}"
    )

    retain_until = (datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(days=1)).replace(microsecond=0)

    mode_only = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=_KEY, Body=_BODY, ObjectLockMode="GOVERNANCE"))
    assert mode_only == ("InvalidArgument", _BOTH_REQUIRED), (
        f"a mode without a retain-until date answered {mode_only!r}"
    )
    assert _versions_of(s3, bucket, _KEY) == [], (
        f"the refused mode-only upload left {len(_versions_of(s3, bucket, _KEY))} version(s)"
    )

    date_only = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=_KEY, Body=_BODY, ObjectLockRetainUntilDate=retain_until))
    assert date_only == ("InvalidArgument", _BOTH_REQUIRED), (
        f"a retain-until date without a mode answered {date_only!r}"
    )
    assert _versions_of(s3, bucket, _KEY) == [], (
        f"the refused date-only upload left {len(_versions_of(s3, bucket, _KEY))} version(s)"
    )

    stored = s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY, ObjectLockMode="GOVERNANCE",
                           ObjectLockRetainUntilDate=retain_until)
    version = stored["VersionId"]
    assert _versions_of(s3, bucket, _KEY) == [version], (
        f"after one accepted upload the key holds {len(_versions_of(s3, bucket, _KEY))} versions"
    )
    retention = s3.get_object_retention(Bucket=bucket, Key=_KEY, VersionId=version)["Retention"]
    assert retention["Mode"] == "GOVERNANCE", f"stored retention mode is {retention['Mode']!r}"
    assert retention["RetainUntilDate"] == retain_until, (
        f"stored retain-until is {retention['RetainUntilDate']!r}, sent {retain_until!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=version)["Body"].read()
    assert body == _BODY, f"the retained object reads back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
