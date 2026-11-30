"""directory-bucket-abort-multipart-upload-if-match-initiated-time-mismatch-rejected."""
from __future__ import annotations

from datetime import timedelta

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-abort-multipart-upload-if-match-initiated-time-mismatch-rejected"
GROUP = "conditional-abort"
SERVICES = ["s3"]

_PRECONDITION = "At least one of the pre-conditions you specified did not hold"
_NO_UPLOAD = (
    "The specified multipart upload does not exist. The upload ID might be invalid, "
    "or the multipart upload might have been aborted or completed."
)


def _bucket_api(ctx):
    """Client for bucket-level calls on a directory bucket, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _empty_and_remove(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errs = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errs:
                    raise RuntimeError(f"{len(errs)} object(s) survived emptying: {errs[:2]!r}")
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        _bucket_api(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_directory_bucket(ctx) -> str:
    """A one-zone directory bucket in the first zone of the region that accepts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    stem = ctx.unique_name("sim2real-dab-").lower()
    refusals = []
    for zone_id in sorted(z["ZoneId"] for z in zones)[:6]:
        name = f"{stem}--{zone_id}--x-s3"
        try:
            _bucket_api(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refusals.append((zone_id, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=name: _empty_and_remove(ctx, b))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refusals!r}")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _open_uploads(s3, bucket: str) -> dict:
    """UploadId -> Initiated for every in-progress upload in ``bucket``."""
    found = {}
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            found[up["UploadId"]] = up["Initiated"]
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A directory-bucket AbortMultipartUpload whose x-amz-if-match-initiated-time is not the
    upload's Initiated time is refused with 412 and the upload takes parts; its own time aborts it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_directory_bucket(ctx)
    key = "uploads/pending.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _teardown_upload(s3, bucket, key, u))
    started = _open_uploads(s3, bucket)
    assert upload_id in started, f"the new upload is not listed; {len(started)} upload(s) listed"
    initiated = started[upload_id]

    wrong = initiated - timedelta(hours=1)
    got = _refusal(lambda: s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=wrong))
    assert got == ("PreconditionFailed", _PRECONDITION), (
        f"an abort conditioned on an initiated time an hour early gave {got!r}"
    )

    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                          Body=b"part body after a refused abort")
    assert part["ETag"], f"UploadPart after the refused abort returned {part!r}"
    assert upload_id in _open_uploads(s3, bucket), "the upload vanished after a refused abort"

    status = s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=initiated,
    )["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"an abort conditioned on the upload's own initiated time gave {status!r}"

    assert upload_id not in _open_uploads(s3, bucket), "the aborted upload is still listed"
    dead = _refusal(lambda: s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                                           PartNumber=2, Body=b"late part"))
    assert dead == ("NoSuchUpload", _NO_UPLOAD), f"UploadPart on the aborted upload gave {dead!r}"


def _teardown_upload(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
