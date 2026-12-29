"""multipart-upload-event-hold-without-a-mode-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-upload-event-hold-without-a-mode-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_NEEDS_MODE = "x-amz-object-lock-mode is required when x-amz-object-lock-event-hold is supplied."


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _abort_all_and_delete(s3, bucket: str) -> None:
    """Abort every open upload the bucket holds, then delete the empty bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    s3.delete_bucket(Bucket=bucket)


def _open_uploads(s3, bucket: str, key: str) -> list[str]:
    ids = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key):
        ids += [u["UploadId"] for u in page.get("Uploads", []) if u["Key"] == key]
    return ids


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an upload that starts fails the check."""
    try:
        started = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the upload started instead of being refused: {started.get('UploadId')!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreateMultipartUpload refuses an Object Lock event hold given without a retention mode with
    InvalidRequest and opens no upload; the same hold with GOVERNANCE and a retain-until date starts.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-evhold-nomode-").lower()
    region_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True, **region_args)
    # Aborts whatever upload a wrongly accepted request would open, then removes the bucket.
    ctx.on_cleanup(_undo(lambda b=bucket: _abort_all_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    target = "staged/without-mode.bin"
    code, message = _refused(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key=target, ObjectLockEventHold="ON", ObjectLockEventHoldDurationDays=1))
    assert code == "InvalidRequest", f"an event hold without a mode was refused with {code!r}"
    assert message == _NEEDS_MODE, f"an event hold without a mode was refused with message {message!r}"
    stray = _open_uploads(s3, bucket, target)
    assert stray == [], f"the refused request left {len(stray)} open upload(s) on the key"

    until = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=2, hours=1)).replace(microsecond=0)
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=target, ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until,
        ObjectLockEventHold="ON", ObjectLockEventHoldDurationDays=1)["UploadId"]
    ctx.on_cleanup(_undo(lambda u=upload_id: s3.abort_multipart_upload(
        Bucket=bucket, Key=target, UploadId=u), "NoSuchUpload", "NoSuchBucket"))
    assert isinstance(upload_id, str) and upload_id, (
        f"CreateMultipartUpload returned an upload id of {type(upload_id).__name__}")
    listed = _open_uploads(s3, bucket, target)
    assert listed == [upload_id], (
        f"with a mode the upload should be the key's one open upload, found {len(listed)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
