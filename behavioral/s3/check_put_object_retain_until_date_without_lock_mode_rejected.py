"""put-object-retain-until-date-without-lock-mode-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-retain-until-date-without-lock-mode-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_EXPECTED = (
    "InvalidArgument",
    "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the upload was stored: {result!r}")


def _versions_of(s3, bucket: str, key: str) -> list[dict]:
    """Every version and delete marker stored under exactly ``key``."""
    found: list[dict] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            if entry["Key"] == key:
                found.append(entry)
    return found


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every version, bypassing governance retention, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An upload naming an Object Lock retain-until date but no mode is refused and stores no
    version, while the same upload carrying both values is stored under that retention.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lockdate-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    until = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=1)).replace(microsecond=0)
    refused_key = "date-only.txt"
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=refused_key, Body=b"date only",
                                         ObjectLockRetainUntilDate=until))
    assert got == _EXPECTED, f"a retain-until date with no mode gave {got!r}, expected {_EXPECTED!r}"
    stored = _versions_of(s3, bucket, refused_key)
    assert stored == [], f"the refused upload left {len(stored)} version(s) under its key"

    kept_key = "mode-and-date.txt"
    put = s3.put_object(Bucket=bucket, Key=kept_key, Body=b"mode and date",
                        ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)
    retention = s3.get_object_retention(Bucket=bucket, Key=kept_key,
                                        VersionId=put["VersionId"])["Retention"]
    assert retention["Mode"] == "GOVERNANCE", f"stored retention mode is {retention['Mode']!r}"
    assert retention["RetainUntilDate"] == until, (
        f"stored retain-until date is {retention['RetainUntilDate']!r}, expected {until!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=kept_key)["Body"].read()
    assert body == b"mode and date", f"the stored object reads back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
