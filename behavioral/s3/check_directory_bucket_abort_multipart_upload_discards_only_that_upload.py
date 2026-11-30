"""directory-bucket-abort-multipart-upload-discards-only-that-upload."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-abort-multipart-upload-discards-only-that-upload"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region; a zone ID names the same place in every account.
_EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_NO_UPLOAD_MSG = (
    "The specified multipart upload does not exist. The upload ID might be invalid, "
    "or the multipart upload might have been aborted or completed."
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drain_and_drop(control, data, bucket: str) -> None:
    """Abort open uploads, delete objects, then delete the directory bucket."""
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


def _make_directory_bucket(ctx, control, data) -> str:
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbabort-")
    failures = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            failures.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(
            _teardown(lambda b=bucket: _drain_and_drop(control, data, b), "NoSuchBucket")
        )
        return bucket
    raise AssertionError(f"no directory bucket could be created in {ctx.region}: {failures!r}")


def _open_upload_ids(data, bucket: str, prefix: str) -> set:
    ids = set()
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix):
        ids.update(up["UploadId"] for up in page.get("Uploads", []))
    return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Aborting one multipart upload in a `--x-s3` directory bucket discards that upload and its
    parts, while a sibling upload of the same key stays open and still completes into an object.
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _make_directory_bucket(ctx, control, data)
    assert bucket.endswith("--x-s3"), f"directory bucket name {bucket!r} lacks the --x-s3 suffix"

    key = "staging/ledger.bin"
    doomed = data.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: data.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=doomed), "NoSuchUpload"
    ))
    kept = data.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: data.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=kept), "NoSuchUpload"
    ))
    assert doomed != kept, "two CreateMultipartUpload calls returned the same UploadId"

    doomed_body = b"discard-me:" * 300
    kept_body = b"keep-me:" * 400
    data.upload_part(Bucket=bucket, Key=key, UploadId=doomed, PartNumber=1, Body=doomed_body)
    kept_etag = data.upload_part(
        Bucket=bucket, Key=key, UploadId=kept, PartNumber=1, Body=kept_body
    )["ETag"]

    listed = _open_upload_ids(data, bucket, "staging/")
    assert {doomed, kept} <= listed, f"both uploads should be open before the abort; listed {len(listed)}"

    aborted = data.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=doomed)
    status = aborted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"AbortMultipartUpload answered HTTP {status!r}, expected 204"

    listed = _open_upload_ids(data, bucket, "staging/")
    assert doomed not in listed, "the aborted upload is still listed by ListMultipartUploads"
    assert kept in listed, "aborting one upload removed its sibling of the same key from the listing"

    got = _refusal(lambda: data.list_parts(Bucket=bucket, Key=key, UploadId=doomed))
    assert got == ("NoSuchUpload", _NO_UPLOAD_MSG), f"ListParts on the aborted upload gave {got!r}"

    got = _refusal(lambda: data.upload_part(
        Bucket=bucket, Key=key, UploadId=doomed, PartNumber=2, Body=b"late"
    ))
    assert got == ("NoSuchUpload", _NO_UPLOAD_MSG), f"UploadPart into the aborted upload gave {got!r}"

    parts = data.list_parts(Bucket=bucket, Key=key, UploadId=kept).get("Parts", [])
    seen = [(p["PartNumber"], p["Size"]) for p in parts]
    assert seen == [(1, len(kept_body))], f"the sibling upload's parts changed after the abort: {seen!r}"

    data.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=kept,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": kept_etag}]},
    )
    body = data.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == kept_body, (
        f"the completed object holds {len(body)} bytes starting {body[:16]!r}, "
        f"expected the {len(kept_body)} bytes of the upload that was not aborted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
