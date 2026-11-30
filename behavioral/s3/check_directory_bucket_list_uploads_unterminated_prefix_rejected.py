"""directory-bucket-list-uploads-unterminated-prefix-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-list-uploads-unterminated-prefix-rejected"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# Zone IDs that serve S3 Express One Zone in each Region; the IDs mean the same zones everywhere.
_EXPRESS_ZONE_IDS = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_UNTERMINATED_MSG = (
    "This bucket does not support a prefix that does not end in a delimiter. "
    "Specify a prefix path ending with a delimiter and try again."
)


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


def _code_and_message(fn):
    """(code, message) of the refusal ``fn`` raises; if it succeeds, raise with its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the listing to be refused, but it answered {result!r}")


def _purge(control, data, bucket: str) -> None:
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


def _create_directory_bucket(ctx, control, data) -> str:
    zones = _EXPRESS_ZONE_IDS.get(ctx.region)
    assert zones, f"region {ctx.region!r} is missing from the One Zone zone-ID table"
    stem = ctx.unique_name("sim2real-dbpfx-")
    misses = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            misses.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=name: _purge(control, data, b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone accepted the directory bucket: {misses!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses ListMultipartUploads with a Prefix that does not end in '/',
    with or without a Delimiter, while the same prefix ending in '/' lists the open upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _create_directory_bucket(ctx, control, data)

    key = "inbox/batch-07.json"
    upload_id = data.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: data.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    listed = data.list_multipart_uploads(Bucket=bucket, Prefix="inbox/")
    found = [(u["Key"], u["UploadId"] == upload_id) for u in listed.get("Uploads", [])]
    assert found == [(key, True)], f"Prefix 'inbox/' listed {found!r}, expected the one open upload"

    got = _code_and_message(lambda: data.list_multipart_uploads(Bucket=bucket, Prefix="inbox"))
    assert got == ("InvalidRequest", _UNTERMINATED_MSG), f"Prefix 'inbox' gave {got!r}"

    got = _code_and_message(
        lambda: data.list_multipart_uploads(Bucket=bucket, Prefix="inbox", Delimiter="/")
    )
    assert got == ("InvalidRequest", _UNTERMINATED_MSG), (
        f"Prefix 'inbox' with Delimiter '/' gave {got!r}"
    )

    parts = data.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    assert parts.get("Parts", []) == [], f"the refused listings changed the upload: {parts.get('Parts')!r}"
    again = data.list_multipart_uploads(Bucket=bucket, Prefix="inbox/")
    ids = [u["UploadId"] for u in again.get("Uploads", [])]
    assert ids == [upload_id], f"after the refusals, Prefix 'inbox/' listed {len(ids)} upload(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
