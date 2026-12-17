"""copy-of-an-archived-noncurrent-version-rejected-while-the-current-version-copies."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-of-an-archived-noncurrent-version-rejected-while-the-current-version-copies"
GROUP = "storage_classes"
SERVICES = ["s3"]


def _clear_versions(s3, bucket: str) -> None:
    """Delete each version and marker and then the bucket; any code but NoSuchBucket raises."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refused(call) -> tuple:
    """Return the (code, message) ``call`` is refused with; raise if it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded where a refusal was expected: {result!r}")


def _head_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject naming a noncurrent GLACIER version is refused with InvalidObjectState and writes
    nothing, while copying the same key's current STANDARD version succeeds with its bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpyver-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _clear_versions(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "docs/contract.txt"
    archived_v = s3.put_object(Bucket=bucket, Key=key, Body=b"draft kept in the archive",
                               StorageClass="GLACIER")["VersionId"]
    current_body = b"signed copy kept in standard"
    current_v = s3.put_object(Bucket=bucket, Key=key, Body=current_body)["VersionId"]

    frozen_dest = "copies/from-archived-version.txt"
    got = _refused(lambda: s3.copy_object(
        Bucket=bucket, Key=frozen_dest,
        CopySource={"Bucket": bucket, "Key": key, "VersionId": archived_v}))
    assert got == ("InvalidObjectState",
                   "Operation is not valid for the source object's storage class"), (
        f"copying the archived noncurrent version answered {got!r}"
    )
    status = _head_status(s3, bucket, frozen_dest)
    assert status == 404, f"the refused copy's destination answers HeadObject with {status}"

    live_dest = "copies/from-current-version.txt"
    out = s3.copy_object(Bucket=bucket, Key=live_dest,
                         CopySource={"Bucket": bucket, "Key": key, "VersionId": current_v})
    assert out.get("CopySourceVersionId") == current_v, (
        "CopyObject did not report the named source version back as CopySourceVersionId"
    )
    body = s3.get_object(Bucket=bucket, Key=live_dest)["Body"].read()
    assert body == current_body, f"the copy of the current version reads {body!r}"

    archived_head = s3.head_object(Bucket=bucket, Key=key, VersionId=archived_v)
    assert archived_head.get("StorageClass") == "GLACIER", (
        f"the archived version now reads StorageClass={archived_head.get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
