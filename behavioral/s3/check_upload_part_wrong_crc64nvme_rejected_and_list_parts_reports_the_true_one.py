"""upload-part-wrong-crc64nvme-rejected-and-list-parts-reports-the-true-one."""
from __future__ import annotations

import base64

from awscrt.checksums import crc64nvme
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-wrong-crc64nvme-rejected-and-list-parts-reports-the-true-one"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "ledger/segment-0001.bin"
# One part of deterministic bytes; a lone part may be any size.
_SEGMENT = bytes((i * 31 + 7) % 251 for i in range(196_608))


def _crc64_b64(data: bytes) -> str:
    """The CRC-64/NVME of ``data`` as base64 of its eight big-endian bytes."""
    return base64.b64encode(crc64nvme(data).to_bytes(8, "big")).decode("ascii")


def _undo(fn, *gone: str):
    """A teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """UploadPart refuses a CRC64NVME that is not of the part's bytes and stores no part; the true
    CRC64NVME is kept, ListParts reports it, and the completed object serves it as its checksum.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-crc64part-")
    ctx.on_cleanup(_undo(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    started = s3.create_multipart_upload(
        Bucket=bucket, Key=_KEY, ChecksumAlgorithm="CRC64NVME", ChecksumType="FULL_OBJECT"
    )
    upload_id = started["UploadId"]
    ctx.on_cleanup(_undo(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id),
        "NoSuchUpload",
    ))
    opened = (started.get("ChecksumAlgorithm"), started.get("ChecksumType"))
    assert opened == ("CRC64NVME", "FULL_OBJECT"), f"CreateMultipartUpload answered {opened!r}"

    true_sum = _crc64_b64(_SEGMENT)
    other_sum = _crc64_b64(_SEGMENT[:-1])
    assert other_sum != true_sum, "the two CRC64NVME values must differ for the refusal to mean anything"

    code, message, status = _refusal(lambda: s3.upload_part(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_SEGMENT,
        ChecksumAlgorithm="CRC64NVME", ChecksumCRC64NVME=other_sum,
    ))
    assert (code, message) == (
        "BadDigest", "The CRC64NVME you specified did not match the calculated checksum."
    ), f"a part sent with the CRC64NVME of one byte fewer gave {(code, message)!r}"
    assert status == 400, f"the BadDigest refusal came back with HTTP {status!r}, expected 400"

    empty = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    assert not empty.get("Parts", []), (
        f"the refused part left {[p.get('PartNumber') for p in empty.get('Parts', [])]!r} in ListParts"
    )

    stored = s3.upload_part(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_SEGMENT,
        ChecksumAlgorithm="CRC64NVME", ChecksumCRC64NVME=true_sum,
    )
    assert stored.get("ChecksumCRC64NVME") == true_sum, (
        f"UploadPart echoed ChecksumCRC64NVME {stored.get('ChecksumCRC64NVME')!r}, sent {true_sum!r}"
    )

    listing = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    parts = [(p["PartNumber"], p.get("ChecksumCRC64NVME"), p["Size"]) for p in listing["Parts"]]
    assert parts == [(1, true_sum, len(_SEGMENT))], (
        f"ListParts reported {parts!r}, expected part 1 with {true_sum!r} and {len(_SEGMENT)} bytes"
    )
    header = (listing.get("ChecksumAlgorithm"), listing.get("ChecksumType"))
    assert header == ("CRC64NVME", "FULL_OBJECT"), f"ListParts described the upload as {header!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, ChecksumType="FULL_OBJECT",
        ChecksumCRC64NVME=true_sum,
        MultipartUpload={"Parts": [
            {"PartNumber": 1, "ETag": stored["ETag"], "ChecksumCRC64NVME": true_sum},
        ]},
    )
    closed = (done.get("ChecksumCRC64NVME"), done.get("ChecksumType"))
    assert closed == (true_sum, "FULL_OBJECT"), (
        f"CompleteMultipartUpload answered {closed!r}, expected {(true_sum, 'FULL_OBJECT')!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    data = got["Body"].read()
    assert data == _SEGMENT, f"the object reads {len(data)} bytes, not the {len(_SEGMENT)} uploaded"
    served = (got.get("ChecksumCRC64NVME"), got.get("ChecksumType"))
    assert served == (_crc64_b64(data), "FULL_OBJECT"), (
        f"GetObject served checksum {served!r} for bytes whose CRC64NVME is {_crc64_b64(data)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
