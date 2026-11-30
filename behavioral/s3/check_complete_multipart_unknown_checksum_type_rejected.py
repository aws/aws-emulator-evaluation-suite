"""complete-multipart-unknown-checksum-type-rejected."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-unknown-checksum-type-rejected"
GROUP = "multipart-checksum"
SERVICES = ["s3"]

_BODY = b"0123456789abcdef" * 4096


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_and_drop(s3, bucket):
    """Abort uploads, remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            _gone_ok(lambda u=up: s3.abort_multipart_upload(
                Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """CompleteMultipartUpload refuses a ChecksumType outside COMPOSITE and FULL_OBJECT, leaves the
    upload open and the key absent, and the same parts then complete as COMPOSITE.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpuct-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _gone_ok(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))

    key = "assembled/object.bin"
    upload = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32", ChecksumType="COMPOSITE"
    )
    upload_id = upload["UploadId"]
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))

    part_crc = base64.b64encode(zlib.crc32(_BODY).to_bytes(4, "big")).decode()
    part = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=_BODY,
        ChecksumCRC32=part_crc,
    )
    assert part.get("ChecksumCRC32") == part_crc, (
        f"UploadPart echoed CRC32 {part.get('ChecksumCRC32')!r}, expected {part_crc!r}"
    )
    parts = {"Parts": [{"PartNumber": 1, "ETag": part["ETag"], "ChecksumCRC32": part_crc}]}

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts,
        ChecksumType="PER_PART",
    ))
    assert got == ("InvalidRequest", "Value for x-amz-checksum-type header is invalid."), (
        f"ChecksumType PER_PART was refused with {got!r}"
    )

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert missing[0] == "404", f"the refused completion left an object behind: HeadObject gave {missing!r}"
    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    numbers = [p["PartNumber"] for p in listed.get("Parts", [])]
    assert numbers == [1], f"the open upload should still hold part 1, ListParts shows {numbers!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=parts,
        ChecksumType="COMPOSITE",
    )
    assert done.get("ChecksumType") == "COMPOSITE", (
        f"the COMPOSITE completion reported ChecksumType {done.get('ChecksumType')!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head["ContentLength"] == len(_BODY), (
        f"the assembled object is {head['ContentLength']!r} bytes, expected {len(_BODY)}"
    )
    assert head.get("ChecksumType") == "COMPOSITE", (
        f"HeadObject reports ChecksumType {head.get('ChecksumType')!r}, expected 'COMPOSITE'"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _BODY, f"GetObject returned {len(body)} bytes that differ from the uploaded part"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
