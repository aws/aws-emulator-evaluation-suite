"""multipart-upload-event-hold-carries-to-the-completed-object."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-upload-event-hold-carries-to-the-completed-object"
GROUP = "object-lock"
SERVICES = ["s3"]

_PART = b"0123456789abcdef" * 4096
_VERSION_ID = re.compile(r"^[A-Za-z0-9._-]+$")


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _clear_locked_bucket(s3, bucket: str) -> None:
    """Abort open uploads, release event holds, delete versions under governance bypass, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        versions = page.get("Versions", [])
        for v in versions:
            try:
                ret = s3.get_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]).get("Retention", {})
            except ClientError as exc:
                # A version written without lock settings has no retention to release.
                if exc.response["Error"]["Code"] != "NoSuchObjectLockConfiguration":
                    raise
                ret = {}
            if ret.get("EventHold") == "ON":
                s3.put_object_retention(
                    Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                    BypassGovernanceRetention=True,
                    Retention={"Mode": ret["Mode"], "RetainUntilDate": ret["RetainUntilDate"],
                               "EventHold": "OFF"})
        batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in versions + page.get("DeleteMarkers", [])]
        if batch:
            res = s3.delete_objects(Bucket=bucket, BypassGovernanceRetention=True,
                                    Delete={"Objects": batch, "Quiet": True})
            if res.get("Errors"):
                raise AssertionError(f"versions the bucket would not give up: {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _head_code(s3, bucket: str, key: str) -> str:
    """The error code HeadObject answers with for an absent key; a found object fails the check."""
    try:
        found = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"the key already holds an object of {found.get('ContentLength')!r} bytes")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Object Lock event hold settings given to CreateMultipartUpload are applied to the object the
    upload completes, read back by HeadObject and GetObjectRetention; an unheld key gets none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-evhold-mpu-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    else:
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda b=bucket: _clear_locked_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    retain = (datetime.datetime.now(datetime.timezone.utc)
              + datetime.timedelta(days=4)).replace(microsecond=0)
    upload = s3.create_multipart_upload(
        Bucket=bucket, Key="held/assembled.bin", ObjectLockMode="GOVERNANCE",
        ObjectLockRetainUntilDate=retain, ObjectLockEventHold="ON",
        ObjectLockEventHoldDurationDays=2)["UploadId"]
    ctx.on_cleanup(_undo(lambda u=upload: s3.abort_multipart_upload(
        Bucket=bucket, Key="held/assembled.bin", UploadId=u), "NoSuchUpload", "NoSuchBucket"))
    assert isinstance(upload, str) and upload, (
        f"CreateMultipartUpload returned an upload id of type {type(upload).__name__}")

    pending = _head_code(s3, bucket, "held/assembled.bin")
    assert pending == "404", f"HeadObject of a key with only an open upload answered {pending!r}"

    part = s3.upload_part(Bucket=bucket, Key="held/assembled.bin", UploadId=upload,
                          PartNumber=1, Body=_PART)
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key="held/assembled.bin", UploadId=upload,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
    version = done.get("VersionId")
    assert isinstance(version, str) and version != "null" and _VERSION_ID.match(version), (
        "CompleteMultipartUpload in a versioned bucket returned no well-formed version id")

    head = s3.head_object(Bucket=bucket, Key="held/assembled.bin", VersionId=version)
    carried = (head.get("ObjectLockMode"), head.get("ObjectLockEventHold"),
               head.get("ObjectLockEventHoldDurationDays"), head["ContentLength"])
    assert carried == ("GOVERNANCE", "ON", 2, len(_PART)), (
        f"the completed object reads back (mode, hold, days, length) = {carried!r}")
    until = head.get("ObjectLockRetainUntilDate")
    assert until == retain, (
        f"the completed object retains until {until!r}, not the {retain!r} the upload named")

    ret = s3.get_object_retention(Bucket=bucket, Key="held/assembled.bin",
                                  VersionId=version)["Retention"]
    assert (ret.get("Mode"), ret.get("EventHold")) == ("GOVERNANCE", "ON"), (
        f"GetObjectRetention of the completed object reports {ret!r}")
    body = s3.get_object(Bucket=bucket, Key="held/assembled.bin", VersionId=version)["Body"].read()
    assert body == _PART, f"the completed object read back {len(body)} bytes, not its one part"

    s3.put_object(Bucket=bucket, Key="unheld.bin", Body=b"no lock headers")
    plain = s3.head_object(Bucket=bucket, Key="unheld.bin")
    unheld = (plain.get("ObjectLockMode"), plain.get("ObjectLockEventHold"))
    assert unheld == (None, None), (
        f"an upload with no lock headers in a bucket with no default reads back {unheld!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
