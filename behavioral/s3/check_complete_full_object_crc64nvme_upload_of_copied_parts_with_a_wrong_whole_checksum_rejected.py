"""complete-full-object-crc64nvme-upload-of-copied-parts-with-a-wrong-whole-checksum-rejected."""
from __future__ import annotations

import base64
import re

from awscrt.checksums import crc64nvme
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-full-object-crc64nvme-upload-of-copied-parts-with-a-wrong-whole-checksum-rejected"
GROUP = "multipart_checksums"
SERVICES = ["s3"]

_ALGORITHM = "CRC64NVME"


def _nvme(data: bytes) -> str:
    return base64.b64encode(crc64nvme(data).to_bytes(8, "big")).decode("ascii")


def _refusal(call):
    """The error ``call`` is refused with; an accepted call raises instead."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _tear_down(s3, bucket: str) -> None:
    """Delete open uploads, objects and the bucket; any code but NoSuchBucket is raised."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for entry in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A full-object CRC64NVME upload assembled by UploadPartCopy refuses a completion whose
    whole-object checksum is not the CRC-64/NVME of the copied bytes, and lands no object; the true one completes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fobad-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _tear_down(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "full-object-digest"}]}
    )

    payload = b"".join(f"event={i};kind={'abc'[i % 3]}\n".encode() for i in range(4000))
    s3.put_object(Bucket=bucket, Key="journal/events.log", Body=payload)
    split = len(payload) // 3

    key = "journal/events-copy.log"
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm=_ALGORITHM, ChecksumType="FULL_OBJECT"
    )["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert isinstance(upload_id, str) and re.fullmatch(r"[!-~]+", upload_id), (
        f"CreateMultipartUpload answered an UploadId of type {type(upload_id).__name__} "
        f"and length {len(upload_id) if isinstance(upload_id, str) else 0}, expected a non-empty opaque token"
    )

    copy = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": "journal/events.log"},
    )["CopyPartResult"]
    parts = [{"PartNumber": 1, "ETag": copy["ETag"], "ChecksumCRC64NVME": copy["ChecksumCRC64NVME"]}]
    true_sum = _nvme(payload)
    assert copy["ChecksumCRC64NVME"] == true_sum, (
        f"the copied part reported ChecksumCRC64NVME {copy['ChecksumCRC64NVME']!r}, expected {true_sum!r}"
    )
    false_sum = _nvme(payload[split:])
    assert false_sum != true_sum, "a suffix of the payload shares its CRC-64/NVME"

    answer = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, ChecksumType="FULL_OBJECT",
        ChecksumCRC64NVME=false_sum, MultipartUpload={"Parts": parts},
    ))
    digest_refusal = (
        "BadDigest", f"The {_ALGORITHM.lower()} you specified did not match the calculated checksum."
    )
    assert answer == digest_refusal, (
        f"the wrong whole-object checksum was answered {answer!r}, expected {digest_refusal!r}"
    )

    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert absent[0] == "404", f"HeadObject after the refusal answered {absent!r}"
    open_ids = [u["UploadId"] for page in s3.get_paginator("list_multipart_uploads").paginate(
        Bucket=bucket, Prefix=key) for u in page.get("Uploads", [])]
    assert open_ids == [upload_id], f"after the refusal the open uploads are {len(open_ids)}, expected 1"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, ChecksumType="FULL_OBJECT",
        ChecksumCRC64NVME=true_sum, MultipartUpload={"Parts": parts},
    )
    assert (done.get("ChecksumCRC64NVME"), done.get("ChecksumType")) == (true_sum, "FULL_OBJECT"), (
        f"the accepted completion answered {(done.get('ChecksumCRC64NVME'), done.get('ChecksumType'))!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert (head.get("ChecksumCRC64NVME"), head["ContentLength"]) == (true_sum, len(payload)), (
        f"HeadObject reported {(head.get('ChecksumCRC64NVME'), head['ContentLength'])!r}, "
        f"expected {(true_sum, len(payload))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
