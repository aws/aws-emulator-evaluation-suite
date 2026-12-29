"""get-part-serves-the-part-behind-a-delete-marker."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-serves-the-part-behind-a-delete-marker"
GROUP = "multipart-ranges"
SERVICES = ["s3"]

_KEY = "exports/region-west/summary.json"


def _empty_and_drop(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and marker, then the bucket."""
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


def _await_versioning(s3, bucket: str) -> None:
    """Write a probe key until it is given a real VersionId: enabling versioning takes effect late."""
    delay = 1.0
    for _ in range(10):
        vid = s3.put_object(Bucket=bucket, Key="probe/versioning", Body=b"probe").get("VersionId")
        if vid and vid != "null":
            return
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("ten probe writes after enabling versioning were all given VersionId 'null'")


def _opaque_id(value, what: str) -> str:
    """Assert an S3 version or upload id is opaque text: non-empty, not 'null', no whitespace, <= 1024 bytes."""
    assert isinstance(value, str) and value and value != "null", f"{what} was {value!r}"
    assert len(value.encode()) <= 1024 and not any(c.isspace() for c in value), (
        f"{what} is not an opaque token: {len(value)} characters"
    )
    return value


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of a refused call; an answer raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, got {answer['ResponseMetadata']['HTTPStatusCode']}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A delete marker hides the key from GetObject, yet GetPart still serves the completed
    upload's part and its range from the version beneath the marker.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpdm-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    _await_versioning(s3, bucket)

    data = b'{"region": "west", "orders": 1842, "returns": 37, "late": 5, "window": "weekly"}\n'
    upload_id = _opaque_id(
        s3.create_multipart_upload(Bucket=bucket, Key=_KEY).get("UploadId"), "CreateMultipartUpload UploadId"
    )
    part = s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=data)
    built = _opaque_id(
        s3.complete_multipart_upload(
            Bucket=bucket, Key=_KEY, UploadId=upload_id,
            MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
        ).get("VersionId"),
        "the completed upload's VersionId",
    )

    marker = s3.delete_object(Bucket=bucket, Key=_KEY)
    assert marker.get("DeleteMarker") is True, f"DeleteObject answered DeleteMarker={marker.get('DeleteMarker')!r}"
    marker_id = _opaque_id(marker.get("VersionId"), "the delete marker's VersionId")
    assert marker_id != built, "the delete marker reported the same VersionId as the upload"
    status, code, message = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_KEY))
    assert (status, code, message) == (404, "NoSuchKey", "The specified key does not exist."), (
        f"GetObject behind the delete marker answered {(status, code, message)!r}"
    )

    whole = s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1)
    assert whole["Body"].read() == data, "GetPart behind the delete marker read back other bytes"
    assert whole.get("VersionId") == built, (
        f"GetPart behind the delete marker named version {whole.get('VersionId')!r}, upload built {built!r}"
    )

    ranged = s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Range="bytes=-12")
    assert ranged["Body"].read() == data[-12:], "the suffix range behind the delete marker read other bytes"
    assert ranged.get("ContentRange") == f"bytes {len(data) - 12}-{len(data) - 1}/{len(data)}", (
        f"the suffix range came with ContentRange {ranged.get('ContentRange')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
