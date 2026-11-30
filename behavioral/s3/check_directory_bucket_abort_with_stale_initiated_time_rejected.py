"""directory-bucket-abort-with-stale-initiated-time-rejected."""
from __future__ import annotations

import datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-abort-with-stale-initiated-time-rejected"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# S3 Express One Zone zone IDs per Region; zone IDs are the same physical zones in every account.
_ZONES_BY_REGION = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_PRECONDITION_MSG = "At least one of the pre-conditions you specified did not hold"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(HTTP status, code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _empty_then_delete(control, data, bucket: str) -> None:
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


def _directory_bucket(ctx, control, data) -> str:
    zones = _ZONES_BY_REGION.get(ctx.region)
    assert zones, f"region {ctx.region!r} has no S3 Express One Zone zone IDs in this table"
    base = ctx.unique_name("sim2real-dbinit-")
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=name: _empty_then_delete(control, data, b), "NoSuchBucket"))
        return name
    raise AssertionError(f"every zone refused the directory bucket: {refused!r}")


def _initiated(data, bucket: str, folder: str, upload_id: str):
    """The Initiated timestamp ListMultipartUploads reports for ``upload_id``, or None."""
    # A directory bucket accepts only a listing prefix that ends in the delimiter.
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=folder):
        for up in page.get("Uploads", []):
            if up["UploadId"] == upload_id:
                return up["Initiated"]
    return None


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a directory bucket, AbortMultipartUpload with an IfMatchInitiatedTime other than the
    upload's own is refused with 412 and leaves the upload and its parts; the matching time aborts.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_AbortMultipartUpload.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _directory_bucket(ctx, control, data)

    folder = "drafts/"
    key = folder + "sheet.csv"
    upload_id = data.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: data.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))
    part = b"col_a,col_b\n" * 200
    data.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=part)

    started = _initiated(data, bucket, folder, upload_id)
    assert isinstance(started, datetime.datetime), (
        f"ListMultipartUploads gave Initiated {started!r} for the open upload, expected a timestamp"
    )
    stale = started - datetime.timedelta(hours=1)

    got = _refused(lambda: data.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=stale
    ))
    assert got == (412, "PreconditionFailed", _PRECONDITION_MSG), (
        f"abort with an initiated time one hour early gave {got!r}"
    )

    assert _initiated(data, bucket, folder, upload_id) == started, (
        "the refused abort removed the upload or changed its Initiated time"
    )
    sizes = [p["Size"] for p in data.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]]
    assert sizes == [len(part)], f"the refused abort changed the upload's parts: sizes {sizes!r}"

    done = data.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=started
    )
    status = done["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"abort with the upload's own initiated time answered HTTP {status!r}"
    assert _initiated(data, bucket, folder, upload_id) is None, (
        "the upload is still listed after the abort whose initiated time matched"
    )

    again = data.abort_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, IfMatchInitiatedTime=stale
    )
    status = again["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, (
        f"a conditional abort of an upload that no longer exists answered HTTP {status!r}, expected 204"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
