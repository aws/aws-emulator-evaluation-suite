"""directory-bucket-delete-with-in-progress-multipart-upload-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-in-progress-multipart-upload-rejected"
GROUP = "directory-bucket-deletion"
SERVICES = ["s3"]

# Zone IDs serving S3 Express One Zone, per Region; zone IDs name the same physical zone in
# every account, unlike zone names.
_EXPRESS_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _regional(ctx):
    """Bucket-level calls on a directory bucket go to the Regional endpoint, sessionless."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _ignore_missing(undo, *gone_codes):
    """Run ``undo``; only the codes that mean the resource is already gone are tolerated."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return _run


def _abort_all(s3, bucket):
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for upload in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=upload["Key"], UploadId=upload["UploadId"])


def _directory_bucket(ctx, control):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for Region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbmpu-")
    refused = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}})
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_ignore_missing(lambda b=name: control.delete_bucket(Bucket=b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {refused!r}")


def _refusal(call):
    """The (code, message) a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _open_uploads(s3, bucket):
    keys = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.extend(u["Key"] for u in page.get("Uploads") or [])
    return keys


def _gone(ctx, control, bucket):
    """Poll HeadBucket until the deleted bucket answers 404; returns the last status seen."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    while True:
        try:
            control.head_bucket(Bucket=bucket)
            status = 200
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        if status == 404 or time.monotonic() > deadline:
            return status
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A directory bucket holding only an in-progress multipart upload cannot be deleted; once the
    upload is aborted the same delete succeeds and the bucket is gone.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-empty.html
    """
    control = _regional(ctx)
    zonal = ctx.client("s3")
    bucket = _directory_bucket(ctx, control)

    upload = zonal.create_multipart_upload(Bucket=bucket, Key="staging/blob.bin")["UploadId"]
    ctx.on_cleanup(_ignore_missing(lambda: _abort_all(zonal, bucket), "NoSuchBucket", "NoSuchUpload"))
    zonal.upload_part(Bucket=bucket, Key="staging/blob.bin", UploadId=upload, PartNumber=1,
                      Body=b"in-progress part " * 64)
    listed = zonal.list_objects_v2(Bucket=bucket).get("KeyCount")
    assert listed == 0, f"the bucket should hold no completed object, ListObjectsV2 KeyCount was {listed!r}"

    code, message = _refusal(lambda: control.delete_bucket(Bucket=bucket))
    assert (code, message) == ("BucketNotEmpty", "The bucket you tried to delete is not empty"), (
        f"DeleteBucket with an in-progress upload was refused with {(code, message)!r}"
    )
    control.head_bucket(Bucket=bucket)
    pending = _open_uploads(zonal, bucket)
    assert pending == ["staging/blob.bin"], f"the upload should survive the refused delete, saw {pending!r}"

    zonal.abort_multipart_upload(Bucket=bucket, Key="staging/blob.bin", UploadId=upload)
    pending = _open_uploads(zonal, bucket)
    assert pending == [], f"aborted upload still listed: {pending!r}"

    control.delete_bucket(Bucket=bucket)
    status = _gone(ctx, control, bucket)
    assert status == 404, f"HeadBucket on the deleted directory bucket answered {status!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
