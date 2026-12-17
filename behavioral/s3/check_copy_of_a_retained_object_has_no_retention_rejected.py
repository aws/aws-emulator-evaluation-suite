"""copy-of-a-retained-object-has-no-retention-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-of-a-retained-object-has-no-retention-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_RETENTION = ("NoSuchObjectLockConfiguration",
                 "The specified object does not have a ObjectLock configuration")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


def _remove_lock_bucket(s3, bucket: str) -> None:
    """Delete every version (bypassing GOVERNANCE retention), then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            versions = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if versions:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": versions},
                                           BypassGovernanceRetention=True).get("Errors")
                if errors:
                    raise AssertionError(f"DeleteObjects left {len(errors)} version(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject without lock headers, in a bucket with no default retention, makes a copy whose
    GetObjectRetention is NoSuchObjectLockConfiguration while the GOVERNANCE source keeps its own.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lockcopy-")
    params = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_lock_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lock = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert lock == {"ObjectLockEnabled": "Enabled"}, (
        f"the bucket's object lock configuration read back {lock!r}, expected enabled with no default rule")

    until = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).replace(
        microsecond=0)
    s3.put_object(Bucket=bucket, Key="contract.pdf", Body=b"signed contract",
                  ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)
    source = s3.get_object_retention(Bucket=bucket, Key="contract.pdf")["Retention"]
    assert source["Mode"] == "GOVERNANCE" and source["RetainUntilDate"] == until, (
        f"the source's retention read back {source!r}, expected GOVERNANCE until {until.isoformat()}")

    s3.copy_object(Bucket=bucket, Key="contract-copy.pdf",
                   CopySource={"Bucket": bucket, "Key": "contract.pdf"})
    got = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key="contract-copy.pdf"))
    assert got == _NO_RETENTION, f"GetObjectRetention on the copy answered {got!r}, want {_NO_RETENTION!r}"
    head = s3.head_object(Bucket=bucket, Key="contract-copy.pdf")
    assert "ObjectLockMode" not in head and "ObjectLockRetainUntilDate" not in head, (
        f"HeadObject on the copy reports lock fields "
        f"{(head.get('ObjectLockMode'), head.get('ObjectLockRetainUntilDate'))!r}")
    copy_body = s3.get_object(Bucket=bucket, Key="contract-copy.pdf")["Body"].read()
    assert copy_body == b"signed contract", f"the copy holds {copy_body!r}"

    still = s3.get_object_retention(Bucket=bucket, Key="contract.pdf")["Retention"]
    assert still == source, f"copying changed the source's retention to {still!r}"

    s3.put_object_retention(Bucket=bucket, Key="contract-copy.pdf",
                            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until})
    applied = s3.get_object_retention(Bucket=bucket, Key="contract-copy.pdf")["Retention"]
    assert applied == {"Mode": "GOVERNANCE", "RetainUntilDate": until}, (
        f"after PutObjectRetention the copy's retention read {applied!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
