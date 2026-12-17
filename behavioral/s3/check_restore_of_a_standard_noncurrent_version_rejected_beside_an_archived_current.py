"""restore-of-a-standard-noncurrent-version-rejected-beside-an-archived-current."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-of-a-standard-noncurrent-version-rejected-beside-an-archived-current"
GROUP = "storage_classes"
SERVICES = ["s3"]

_RESTORE = {"Days": 1, "GlacierJobParameters": {"Tier": "Standard"}}


def _purge(s3, bucket: str) -> None:
    """Remove all versions and delete markers, then the bucket; anything but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _code_and_message(call) -> tuple:
    """The refusal ``call`` raises as (code, message); returning normally fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject judges the storage class of the version it names: a STANDARD noncurrent
    version is refused with InvalidObjectState though the key's current version is GLACIER.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstver-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "records/mixed-classes.txt"
    standard_body = b"kept in the standard class"
    standard_v = s3.put_object(Bucket=bucket, Key=key, Body=standard_body)["VersionId"]
    glacier_v = s3.put_object(Bucket=bucket, Key=key, Body=b"moved to the archive class",
                              StorageClass="GLACIER")["VersionId"]

    current = s3.head_object(Bucket=bucket, Key=key)
    assert current["VersionId"] == glacier_v and current.get("StorageClass") == "GLACIER", (
        f"the key's current version reads StorageClass={current.get('StorageClass')!r}"
    )

    got = _code_and_message(lambda: s3.restore_object(
        Bucket=bucket, Key=key, VersionId=standard_v, RestoreRequest=_RESTORE))
    assert got == ("InvalidObjectState",
                   "Restore is not allowed for the object's current storage class"), (
        f"RestoreObject on the STANDARD noncurrent version answered {got!r}"
    )

    old_head = s3.head_object(Bucket=bucket, Key=key, VersionId=standard_v)
    assert "Restore" not in old_head and "StorageClass" not in old_head, (
        f"the refused restore marked the STANDARD version: Restore={old_head.get('Restore')!r}, "
        f"StorageClass={old_head.get('StorageClass')!r}"
    )
    old_body = s3.get_object(Bucket=bucket, Key=key, VersionId=standard_v)["Body"].read()
    assert old_body == standard_body, f"the STANDARD version now reads {old_body!r}"

    resp = s3.restore_object(Bucket=bucket, Key=key, VersionId=glacier_v, RestoreRequest=_RESTORE)
    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"RestoreObject on the archived current version answered HTTP {status}"

    deadline = time.monotonic() + 60
    while True:
        restore = s3.head_object(Bucket=bucket, Key=key, VersionId=glacier_v).get("Restore")
        if restore:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the accepted restore never showed a Restore header within 60s")
        time.sleep(2)
    assert restore.startswith("ongoing-request="), f"the archived version reads Restore={restore!r}"

    old_after = s3.head_object(Bucket=bucket, Key=key, VersionId=standard_v)
    assert "Restore" not in old_after, (
        f"restoring the GLACIER version marked the STANDARD one with {old_after.get('Restore')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
