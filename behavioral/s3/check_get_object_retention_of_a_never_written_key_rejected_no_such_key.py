"""get-object-retention-of-a-never-written-key-rejected-no-such-key."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-retention-of-a-never-written-key-rejected-no-such-key"
GROUP = "object-lock"
SERVICES = ["s3"]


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


def _versions(s3, bucket: str, prefix: str) -> list:
    """Every version and delete marker under ``prefix``, across all pages."""
    found = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        found += [v["Key"] for v in page.get("Versions", [])]
        found += [m["Key"] for m in page.get("DeleteMarkers", [])]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an Object Lock bucket, GetObjectRetention of a key never written is NoSuchKey and makes
    no version, while a written key without retention is NoSuchObjectLockConfiguration until set.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectRetention.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ret-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    written = "records/written.txt"
    version = s3.put_object(Bucket=bucket, Key=written, Body=b"retained bytes").get("VersionId")
    assert isinstance(version, str) and version not in ("", "null"), (
        f"a put to an Object Lock bucket must get a real version id, as Object Lock turns "
        f"versioning on, but got {version!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key=written, VersionId=version,
                                 BypassGovernanceRetention=True),
        "NoSuchKey", "NoSuchVersion"))

    unset = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key=written))
    assert unset == ("NoSuchObjectLockConfiguration",
                     "The specified object does not have a ObjectLock configuration"), (
        f"a written key with no retention must be NoSuchObjectLockConfiguration, got {unset!r}"
    )

    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).replace(
        microsecond=0)
    s3.put_object_retention(Bucket=bucket, Key=written,
                            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until})
    got = s3.get_object_retention(Bucket=bucket, Key=written)["Retention"]
    assert got["Mode"] == "GOVERNANCE" and got["RetainUntilDate"] == until, (
        f"the retention just set must read back as GOVERNANCE until {until.isoformat()}, got {got!r}"
    )

    absent = "records/never-written.txt"
    refused = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key=absent))
    assert refused == ("NoSuchKey", "The specified key does not exist."), (
        f"GetObjectRetention of a key never written must be NoSuchKey, got {refused!r}"
    )
    assert _versions(s3, bucket, absent) == [], (
        "the refused read must not create a version or delete marker for the absent key"
    )
    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=absent))
    assert head[0] == "404", f"HeadObject of the absent key must be 404, got {head!r}"

    kept = s3.get_object_retention(Bucket=bucket, Key=written)["Retention"]
    assert kept == got, f"the written key's retention changed after the refusal: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
