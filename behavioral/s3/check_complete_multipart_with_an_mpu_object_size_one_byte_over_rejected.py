"""complete-multipart-with-an-mpu-object-size-one-byte-over-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-with-an-mpu-object-size-one-byte-over-rejected"
GROUP = "multipart"
SERVICES = ["s3"]

_FIRST = 5 * 1024 * 1024
_SECOND = 1537


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Completing an upload with a declared MpuObjectSize one byte above its parts' total is
    refused, no object appears and the upload stays open; the exact total then completes it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpusize-")
    key = "declared/size.bin"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first = bytes((i * 7) % 251 for i in range(_FIRST))
    second = hashlib.sha256(b"tail").digest() * (_SECOND // 32) + b"x" * (_SECOND % 32)
    total = _FIRST + _SECOND
    assert len(second) == _SECOND, f"second part is {len(second)} bytes, expected {_SECOND}"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))
    parts = []
    for number, chunk in ((1, first), (2, second)):
        etag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id,
                              PartNumber=number, Body=chunk)["ETag"]
        parts.append({"PartNumber": number, "ETag": etag})

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": parts}, MpuObjectSize=total + 1))
    want = ("InvalidRequest",
            f"The provided 'x-amz-mp-object-size' header value {total + 1} does not match "
            f"what was computed: {total}")
    assert got == want, f"a declared size one byte over the parts' total gave {got!r}, expected {want!r}"

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert missing == ("404", "Not Found"), (
        f"HeadObject after the refused completion gave {missing!r}, expected ('404', 'Not Found')")

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    sizes = [(p["PartNumber"], p["Size"]) for p in listed.get("Parts", [])]
    assert sizes == [(1, _FIRST), (2, _SECOND)], (
        f"the refused completion must leave both parts in the open upload; ListParts shows {sizes!r}")

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": parts}, MpuObjectSize=total)
    assert done["Key"] == key, f"completion with the exact size answered key {done.get('Key')!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == total, (
        f"the completed object is {head['ContentLength']} bytes, expected {total}")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(first + second).hexdigest(), (
        f"the completed object's bytes are not the two parts in order ({len(body)} bytes read)")

    gone = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    no_upload = ("NoSuchUpload", "The specified upload does not exist. The upload ID may be invalid, "
                 "or the upload may have been aborted or completed.")
    assert gone == no_upload, f"ListParts on the completed upload gave {gone!r}, expected {no_upload!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
