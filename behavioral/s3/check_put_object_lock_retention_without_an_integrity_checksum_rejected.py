"""put-object-lock-retention-without-an-integrity-checksum-rejected."""
from __future__ import annotations

import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-lock-retention-without-an-integrity-checksum-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_EXPECTED = (
    "InvalidRequest",
    "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the upload was stored: {result!r}")


def _key_versions(s3, bucket: str, key: str) -> list[str]:
    """Version ids of every version and delete marker stored under exactly ``key``."""
    ids: list[str] = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            if entry["Key"] == key:
                ids.append(entry["VersionId"])
    return ids


def _remove_bucket(s3, bucket: str) -> None:
    """Delete each version past its governance retention, then the empty bucket."""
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
    """An upload that sets an Object Lock retention without Content-MD5 or a checksum is refused
    and stores nothing; the identical upload with a CRC32 checksum is stored and locked.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    """
    s3 = ctx.client("s3")
    # Only send a checksum when the operation demands one, so the upload goes out without any.
    bare = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    bucket = ctx.unique_name("sim2real-locksum-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    until = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=1)).replace(microsecond=0)
    key = "retained.bin"
    lock = {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": until}

    got = _refusal(lambda: bare.put_object(Bucket=bucket, Key=key, Body=b"retained bytes", **lock))
    assert got == _EXPECTED, f"a locked upload with no checksum gave {got!r}, expected {_EXPECTED!r}"
    left = _key_versions(s3, bucket, key)
    assert left == [], f"the refused upload left {len(left)} version(s) under its key"

    put = bare.put_object(Bucket=bucket, Key=key, Body=b"retained bytes",
                          ChecksumAlgorithm="CRC32", **lock)
    head = s3.head_object(Bucket=bucket, Key=key, VersionId=put["VersionId"])
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"the checksummed upload carries lock mode {head.get('ObjectLockMode')!r}"
    )
    assert head.get("ObjectLockRetainUntilDate") == until, (
        f"the checksummed upload is retained until {head.get('ObjectLockRetainUntilDate')!r}, "
        f"expected {until!r}"
    )
    stored = _key_versions(s3, bucket, key)
    assert stored == [put["VersionId"]], f"the key holds {len(stored)} version(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
