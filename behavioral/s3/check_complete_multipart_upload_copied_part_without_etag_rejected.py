"""complete-multipart-upload-copied-part-without-etag-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-copied-part-without-etag-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_MALFORMED = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mpucopy-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    return bucket


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the completion to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Completing an upload whose copied part is listed without the ETag UploadPartCopy returned
    is refused MalformedXML, no object appears, and the same list with that ETag completes.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)

    source_key = "source/blob.bin"
    source = bytes((i * 7 + 3) % 251 for i in range(6 * _MIB))
    s3.put_object(Bucket=bucket, Key=source_key, Body=source)

    dest_key = "assembled/blob.bin"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=dest_key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda u=upload_id: s3.abort_multipart_upload(Bucket=bucket, Key=dest_key, UploadId=u),
        "NoSuchUpload",
    ))

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=dest_key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": source_key},
        CopySourceRange=f"bytes=0-{5 * _MIB - 1}",
    )
    copy_etag = copied["CopyPartResult"]["ETag"]
    tail = b"tail-part-written-directly"
    tail_etag = s3.upload_part(
        Bucket=bucket, Key=dest_key, UploadId=upload_id, PartNumber=2, Body=tail
    )["ETag"]

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=dest_key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1}, {"PartNumber": 2, "ETag": tail_etag}]},
    ))
    assert got == ("MalformedXML", _MALFORMED), (
        f"completion listing the copied part without its ETag answered {got!r}, "
        f"expected ('MalformedXML', {_MALFORMED!r})"
    )

    listed = s3.list_objects_v2(Bucket=bucket, Prefix=dest_key).get("KeyCount", 0)
    assert listed == 0, f"the refused completion left {listed} object(s) at the destination key"
    parts = s3.list_parts(Bucket=bucket, Key=dest_key, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p["ETag"]) for p in parts] == [(1, copy_etag), (2, tail_etag)], (
        f"after the refusal the upload lists parts {[(p['PartNumber'], p['ETag']) for p in parts]!r}"
        f", expected the copied part and the tail part with the ETags they were stored under"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=dest_key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": copy_etag}, {"PartNumber": 2, "ETag": tail_etag},
        ]},
    )
    body = s3.get_object(Bucket=bucket, Key=dest_key)["Body"].read()
    expected = source[: 5 * _MIB] + tail
    assert body == expected, (
        f"the completed object is {len(body)} bytes, expected {len(expected)}: the first 5 MiB "
        f"of the source followed by the uploaded tail (match={body == expected})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
