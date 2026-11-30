"""upload-part-copy-from-a-delete-marker-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-from-a-delete-marker-version-rejected"
GROUP = "versioned-copy"
SERVICES = ["s3"]

_FIRST_VERSION = b"policy-draft revision=1 approver=pending\n"
_MARKER_SOURCE = (
    "InvalidRequest",
    "The source of a copy request may not specifically refer to a delete marker by version id.",
)


def _refusal(fn):
    """(Code, Message) of the ClientError fn() raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the copy to be refused, but it was accepted: {result!r}")


def _purge_versioned(s3, bucket):
    """Abort uploads, delete every version and marker, then the bucket; only NoSuchBucket is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_open(s3, bucket, key, upload_id):
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy refuses a copy source that names a delete marker by version id and adds no
    part, while the earlier object version named the same way is copied byte for byte.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-upcdm-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _purge_versioned(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    src = "drafts/policy.txt"
    first = s3.put_object(Bucket=bucket, Key=src, Body=_FIRST_VERSION)["VersionId"]
    removed = s3.delete_object(Bucket=bucket, Key=src)
    assert removed.get("DeleteMarker") is True, f"a versioned delete must mint a marker: {removed!r}"
    marker = removed["VersionId"]

    dest = "archive/policy.txt"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=dest)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort_open(s3, bucket, dest, u))

    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=dest, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": src, "VersionId": marker},
    ))
    assert got == _MARKER_SOURCE, f"copy source naming the delete marker: expected {_MARKER_SOURCE!r}, got {got!r}"
    parts = s3.list_parts(Bucket=bucket, Key=dest, UploadId=upload_id).get("Parts", [])
    assert parts == [], f"the refused copy must add no part, ListParts shows {parts!r}"

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=dest, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": src, "VersionId": first},
    )
    assert copied.get("CopySourceVersionId") == first, (
        f"CopySourceVersionId {copied.get('CopySourceVersionId')!r} does not name the copied version"
    )
    s3.complete_multipart_upload(
        Bucket=bucket, Key=dest, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["CopyPartResult"]["ETag"]}]},
    )
    body = s3.get_object(Bucket=bucket, Key=dest)["Body"].read()
    assert body == _FIRST_VERSION, f"object copied from the first version holds {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
