"""create-multipart-upload-user-metadata-over-two-kib-rejected-and-no-upload-opened."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-multipart-upload-user-metadata-over-two-kib-rejected-and-no-upload-opened"
GROUP = "limits"
SERVICES = ["s3"]

_MAX_BYTES = 2048
_REFUSED = "Your metadata headers exceed the maximum allowed metadata size"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> dict:
    """The Error element ``fn`` is answered with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call was expected to be refused, yet it returned {result!r}")


def _clear_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete the written objects, then delete the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _open_uploads(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix)
    return [u["Key"] for page in pages for u in page.get("Uploads", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateMultipartUpload holds user metadata to 2 KB of key and value bytes: at the limit the
    completed object carries it, one byte over is MetadataTooLarge and no upload is opened.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdmpu-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))

    # One entry: a 4-byte key and a value padded so the pair totals the limit.
    fitting = {"note": "m" * (_MAX_BYTES - 4)}
    started = s3.create_multipart_upload(Bucket=bucket, Key="fits/archive.bin", Metadata=fitting)
    upload_id = started["UploadId"]
    payload = b"single final part of a multipart upload\n"
    part = s3.upload_part(Bucket=bucket, Key="fits/archive.bin", UploadId=upload_id,
                          PartNumber=1, Body=payload)
    s3.complete_multipart_upload(
        Bucket=bucket, Key="fits/archive.bin", UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    head = s3.head_object(Bucket=bucket, Key="fits/archive.bin")
    assert head["Metadata"] == fitting, (
        f"the completed object carries metadata keys {sorted(head['Metadata'])!r} with lengths "
        f"{ {k: len(v) for k, v in head['Metadata'].items()}!r}, not the {_MAX_BYTES}-byte entry"
    )
    body = s3.get_object(Bucket=bucket, Key="fits/archive.bin")["Body"].read()
    assert body == payload, f"completed object holds {len(body)} bytes, not the uploaded part"

    oversized = {"note": "m" * (_MAX_BYTES - 3)}
    err = _refused(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key="over/archive.bin", Metadata=oversized))
    assert (err.get("Code"), err.get("Message")) == ("MetadataTooLarge", _REFUSED), (
        f"{_MAX_BYTES + 1} bytes of metadata drew {err.get('Code')!r}: {err.get('Message')!r}"
    )
    assert (err.get("Size"), err.get("MaxSizeAllowed")) == (str(_MAX_BYTES + 1), str(_MAX_BYTES)), (
        f"refusal sizes were {err.get('Size')!r}/{err.get('MaxSizeAllowed')!r}, "
        f"expected {_MAX_BYTES + 1}/{_MAX_BYTES}"
    )
    stray = _open_uploads(s3, bucket, "over/")
    assert stray == [], f"the refused create left open uploads for {stray!r}"
    assert _open_uploads(s3, bucket, "fits/") == [], "the completed upload is still listed as open"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
