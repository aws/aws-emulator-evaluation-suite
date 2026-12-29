"""get-part-serves-a-noncurrent-version-until-that-version-is-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-part-serves-a-noncurrent-version-until-that-version-is-deleted"
GROUP = "multipart-ranges"
SERVICES = ["s3"]

_KEY = "ledgers/2026/branch-totals.dat"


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
    raise AssertionError(
        f"expected a refusal, got {answer['ResponseMetadata']['HTTPStatusCode']} "
        f"ContentRange={answer.get('ContentRange')!r} VersionId present={'VersionId' in answer}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In a versioned bucket GetPart keeps serving a completed upload's part, range included, after
    an overwrite makes that version noncurrent; deleting the version makes it NoSuchUpload.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-gpver-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    _await_versioning(s3, bucket)

    first = b"branch,total\n" + b"".join(f"b{n:03d},{n * 37}\n".encode() for n in range(40))
    upload_id = _opaque_id(
        s3.create_multipart_upload(Bucket=bucket, Key=_KEY).get("UploadId"), "CreateMultipartUpload UploadId"
    )
    part = s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=first)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    built = _opaque_id(done.get("VersionId"), "the completed upload's VersionId")

    whole = s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1)
    assert whole["Body"].read() == first, "GetPart on the current version read back other bytes"
    assert whole.get("VersionId") == built, (
        f"GetPart named version {whole.get('VersionId')!r}, the upload built {built!r}"
    )

    second = b"branch,total\nb000,1\n"
    newer = _opaque_id(s3.put_object(Bucket=bucket, Key=_KEY, Body=second).get("VersionId"), "the overwrite's VersionId")
    assert newer != built, f"the overwrite reported the same VersionId {newer!r} as the upload"
    current = s3.get_object(Bucket=bucket, Key=_KEY)
    assert current["Body"].read() == second and current["VersionId"] == newer, (
        f"after the overwrite GetObject served version {current['VersionId']!r}, expected {newer!r}"
    )

    ranged = s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Range="bytes=13-30")
    assert ranged["Body"].read() == first[13:31], "a ranged GetPart of the noncurrent version read other bytes"
    assert ranged.get("ContentRange") == f"bytes 13-30/{len(first)}", (
        f"the ranged GetPart came with ContentRange {ranged.get('ContentRange')!r}"
    )
    assert ranged.get("VersionId") == built, (
        f"the ranged GetPart named version {ranged.get('VersionId')!r}, the upload built {built!r}"
    )

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=built)
    status, code, message = _refusal(
        lambda: s3.get_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Range="bytes=13-30")
    )
    assert (status, code) == (404, "NoSuchUpload"), (
        f"GetPart after its version was deleted answered {status} {code!r}, expected 404 NoSuchUpload"
    )
    want = ("The specified upload does not exist. The upload ID may be invalid, "
            "or the upload may have been aborted or deleted.")
    assert message == want, f"the NoSuchUpload message was {message!r}"

    left = s3.get_object(Bucket=bucket, Key=_KEY)
    assert left["Body"].read() == second and left["VersionId"] == newer, (
        f"deleting the upload's version changed the current object to version {left['VersionId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
