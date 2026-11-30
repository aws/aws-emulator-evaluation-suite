"""complete-multipart-part-entry-without-etag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-part-entry-without-etag-rejected"
GROUP = "multipart-manifest"
SERVICES = ["s3"]

_SCHEMA_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
_UPLOAD_GONE = (
    "The specified upload does not exist. The upload ID may be invalid, "
    "or the upload may have been aborted or completed."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message, status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then delete the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for upload in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=upload["Key"], UploadId=upload["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _open_upload_ids(s3, bucket: str, key: str) -> list:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
    return [u["UploadId"] for p in pages for u in p.get("Uploads") or [] if u["Key"] == key]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A CompleteMultipartUpload part entry that names its PartNumber but no ETag is refused
    MalformedXML; no object appears, the upload stays open, and the same entry with its ETag completes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-noetag-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "ledger/batch-0001.bin"
    payload = b"row-0001,credit,42\n" * 64
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload"))
    etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=payload)["ETag"]

    listed = [(p["PartNumber"], p["ETag"]) for p in s3.list_parts(
        Bucket=bucket, Key=key, UploadId=upload_id).get("Parts") or []]
    assert listed == [(1, etag)], f"before completion ListParts must show part 1 with its ETag; got {listed!r}"

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": [{"PartNumber": 1}]}))
    assert got == ("MalformedXML", _SCHEMA_MESSAGE, 400), (
        f"a part entry without an ETag must be refused MalformedXML/400 with S3's schema message; got {got!r}"
    )

    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert head[0] == "404" and head[2] == 404, f"no object may exist after the refusal; HeadObject gave {head!r}"
    still = [(p["PartNumber"], p["ETag"]) for p in s3.list_parts(
        Bucket=bucket, Key=key, UploadId=upload_id).get("Parts") or []]
    assert still == [(1, etag)], f"the refused completion must leave part 1 in place; ListParts shows {still!r}"
    assert upload_id in _open_upload_ids(s3, bucket, key), "the refused completion must leave the upload open"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": etag}]})
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == payload, f"the completed object must hold the part's {len(payload)} bytes; read {len(body)}"
    gone = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    assert gone == ("NoSuchUpload", _UPLOAD_GONE, 404), (
        f"a completed upload must answer ListParts NoSuchUpload/404; got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
