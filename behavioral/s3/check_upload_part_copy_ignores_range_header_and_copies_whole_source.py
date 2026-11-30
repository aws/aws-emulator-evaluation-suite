"""upload-part-copy-ignores-range-header-and-copies-whole-source."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-ignores-range-header-and-copies-whole-source"
GROUP = "multipart-copy"
SERVICES = ["s3"]

_MIB = 1024 * 1024
_SLICE = 5 * _MIB  # the smallest size a non-final part may have
_SOURCE = bytes((i * 7 + 3) % 251 for i in range(_SLICE + 4099))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket itself."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _with_header(s3, operation: str, name: str, value: str):
    """Install a handler that adds one raw header to every ``operation`` request; returns its remover."""
    event = f"before-sign.s3.{operation}"

    def add(request, **_):
        request.headers[name] = value

    s3.meta.events.register(event, add, unique_id=f"{CHECK}-{name}")
    return lambda: s3.meta.events.unregister(event, unique_id=f"{CHECK}-{name}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload over a 5 MiB copy-range slice part and a whole-source part (sent with a
    plain Range header) yields an object whose bytes are slice + source and whose ETag is the
    two-part composite of those parts' MD5s.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mpc-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key="source.bin", Body=_SOURCE)
    source = f"{bucket}/source.bin"
    upload = s3.create_multipart_upload(Bucket=bucket, Key="assembled.bin")["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key="assembled.bin", UploadId=upload),
        "NoSuchUpload", "NoSuchBucket"))

    first = s3.upload_part_copy(Bucket=bucket, Key="assembled.bin", UploadId=upload, PartNumber=1,
                                CopySource=source, CopySourceRange=f"bytes=0-{_SLICE - 1}")
    remove = _with_header(s3, "UploadPartCopy", "Range", "bytes=0-3")
    try:
        second = s3.upload_part_copy(Bucket=bucket, Key="assembled.bin", UploadId=upload,
                                     PartNumber=2, CopySource=source)
    finally:
        remove()

    slice_md5 = hashlib.md5(_SOURCE[:_SLICE]).hexdigest()
    whole_md5 = hashlib.md5(_SOURCE).hexdigest()
    got = (first["CopyPartResult"]["ETag"].strip('"'), second["CopyPartResult"]["ETag"].strip('"'))
    assert got == (slice_md5, whole_md5), (
        f"part ETags were {got!r}; expected the slice's MD5 {slice_md5!r} and the whole source's "
        f"{whole_md5!r} (a Range header must not narrow the copy)")

    parts = s3.list_parts(Bucket=bucket, Key="assembled.bin", UploadId=upload)["Parts"]
    sizes = {p["PartNumber"]: p["Size"] for p in parts}
    assert sizes == {1: _SLICE, 2: len(_SOURCE)}, f"ListParts sizes were {sizes!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key="assembled.bin", UploadId=upload,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": first["CopyPartResult"]["ETag"]},
                                   {"PartNumber": 2, "ETag": second["CopyPartResult"]["ETag"]}]})

    obj = s3.get_object(Bucket=bucket, Key="assembled.bin")
    body = obj["Body"].read()
    want = _SOURCE[:_SLICE] + _SOURCE
    assert (len(body), body == want) == (len(want), True), (
        f"assembled object is {len(body)} bytes (matches slice+source: {body == want}); "
        f"expected {len(want)} bytes")
    composite = hashlib.md5(bytes.fromhex(slice_md5) + bytes.fromhex(whole_md5)).hexdigest() + "-2"
    assert obj["ETag"].strip('"') == composite, (
        f"assembled ETag {obj['ETag']!r}, expected the two-part composite {composite!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
