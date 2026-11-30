"""upload-part-copy-foreign-expected-source-bucket-owner-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-foreign-expected-source-bucket-owner-rejected"
GROUP = "bucket-owner-condition"
SERVICES = ["s3"]

# A documentation account id: never the owner of the bucket this check creates.
_OTHER_OWNER = "111122223333"
_MIB = 1024 * 1024


def _source_bytes() -> bytes:
    """Five MiB of deterministic, non-repeating content, the minimum size of a non-final part."""
    block = hashlib.sha256(b"part-copy source").digest()
    out = bytearray()
    while len(out) < 5 * _MIB:
        block = hashlib.sha256(block).digest()
        out.extend(block)
    return bytes(out[: 5 * _MIB])


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        items = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if items:
            res = s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": i["Key"], "VersionId": i["VersionId"]} for i in items],
                "Quiet": True,
            })
            if res.get("Errors"):
                raise AssertionError(f"objects left in {bucket}: {res['Errors']!r}")
    s3.delete_bucket(Bucket=bucket)


def _listed_parts(s3, bucket: str, key: str, upload_id: str) -> list[int]:
    numbers = []
    for page in s3.get_paginator("list_parts").paginate(Bucket=bucket, Key=key, UploadId=upload_id):
        numbers.extend(p["PartNumber"] for p in page.get("Parts", []))
    return sorted(numbers)


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPartCopy naming a source-bucket owner other than the real one is refused with 403 and
    registers no part; the same part copy naming the real owner completes into the right bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-upc-owner-")
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source = _source_bytes()
    s3.put_object(Bucket=bucket, Key="source.bin", Body=source)
    copy_source = {"Bucket": bucket, "Key": "source.bin"}

    key = "assembled.bin"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    # Positive control: part 1 copies the whole source with the real owner named.
    first = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, CopySource=copy_source,
        ExpectedSourceBucketOwner=ctx.account,
    )["CopyPartResult"]["ETag"]

    # Break one thing: part 2 names another account as the source owner.
    got = _refusal(lambda: s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, CopySource=copy_source,
        CopySourceRange="bytes=0-1023", ExpectedSourceBucketOwner=_OTHER_OWNER,
    ))
    assert got == ("AccessDenied", "Access Denied"), (
        f"a part copy expecting a foreign source owner answered {got!r}, not ('AccessDenied', 'Access Denied')"
    )
    parts = _listed_parts(s3, bucket, key, upload_id)
    assert parts == [1], f"after the refused part copy the upload lists parts {parts!r}, expected [1]"

    # Restore: the identical part copy naming the real owner succeeds.
    second = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, CopySource=copy_source,
        CopySourceRange="bytes=0-1023", ExpectedSourceBucketOwner=ctx.account,
    )["CopyPartResult"]["ETag"]
    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": first}, {"PartNumber": 2, "ETag": second},
        ]},
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    want = source + source[:1024]
    assert len(body) == len(want), f"the assembled object is {len(body)} bytes, expected {len(want)}"
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(want).hexdigest(), (
        "the assembled object's bytes differ from the source followed by its first 1024 bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
