"""abort-multipart-upload-initiated-time-mismatch-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "abort-multipart-upload-initiated-time-mismatch-rejected"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# us-west-2 zone IDs serving S3 Express One Zone, from the guide's Endpoints table.
_ZONES = ("usw2-az1", "usw2-az3", "usw2-az4")
_NOT_HELD = "At least one of the pre-conditions you specified did not hold"
_NO_UPLOAD = (
    "The specified multipart upload does not exist. The upload ID might be invalid, "
    "or the multipart upload might have been aborted or completed."
)


def _control_plane(ctx):
    """Directory bucket create and delete, sent without an S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _error(fn):
    """(code, message) of the refusal; a call that goes through fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the request was expected to be refused, but it was accepted")


def _clear(control, s3, bucket: str) -> None:
    """Abort open uploads, delete objects, then delete the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    try:
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _initiated(s3, bucket: str, key: str, upload_id: str):
    # A directory bucket takes only a prefix that ends in its delimiter.
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key.rsplit("/", 1)[0] + "/"):
        for up in page.get("Uploads", []):
            if up["UploadId"] == upload_id:
                return up["Initiated"]
    return None


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a directory bucket, AbortMultipartUpload with an If-Match-Initiated-Time other than the
    upload's start is refused 412 and leaves the upload usable; its real start time aborts it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html
    """
    control = _control_plane(ctx)
    s3 = ctx.client("s3")

    root, bucket, refused = ctx.unique_name("sim2real-mpa-"), None, []
    for zone in _ZONES:
        name = f"{root}--{zone}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            refused.append(exc.response["Error"]["Code"])
            continue
        ctx.on_cleanup(lambda b=name: _clear(control, s3, b))
        bucket = name
        break
    assert bucket is not None, f"no zone in {_ZONES!r} accepted a directory bucket: {refused!r}"

    key = "staged/archive.bin"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    started = _initiated(s3, bucket, key, upload_id)
    assert isinstance(started, dt.datetime), f"the open upload lists Initiated as {started!r}"

    wrong = started + dt.timedelta(hours=1)
    got = _error(lambda: s3.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=wrong))
    assert got == ("PreconditionFailed", _NOT_HELD), (
        f"an initiated time one hour off gave {got!r}, expected ('PreconditionFailed', {_NOT_HELD!r})"
    )

    assert _initiated(s3, bucket, key, upload_id) == started, "the refused abort changed or ended the upload"
    part = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=b"still open")
    parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p["ETag"]) for p in parts] == [(1, part["ETag"])], (
        f"after the refused abort the upload lists parts {[p['PartNumber'] for p in parts]!r}, expected [1]"
    )

    done = s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=started)
    assert done["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"the abort naming the real start time answered {done['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert _initiated(s3, bucket, key, upload_id) is None, "the aborted upload is still listed"
    gone = _error(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    assert gone == ("NoSuchUpload", _NO_UPLOAD), (
        f"ListParts on the aborted upload gave {gone!r}, expected ('NoSuchUpload', {_NO_UPLOAD!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
