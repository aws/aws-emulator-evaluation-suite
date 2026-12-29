"""complete-multipart-listing-a-copied-part-with-a-wrong-crc32c-rejected."""
from __future__ import annotations

import base64
import re

from awscrt.checksums import crc32c
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-listing-a-copied-part-with-a-wrong-crc32c-rejected"
GROUP = "multipart_checksums"
SERVICES = ["s3"]


def _crc32c_b64(data: bytes) -> str:
    return base64.b64encode(crc32c(data).to_bytes(4, "big")).decode("ascii")


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _clear(s3, bucket: str) -> None:
    """Abort uploads, delete objects, delete the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for item in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=item["Key"], UploadId=item["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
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
    """CompleteMultipartUpload naming a copied part with a CRC32C other than the one S3 computed for
    the copy is refused with InvalidPart and creates no object; the computed value then completes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpbad-").lower()
    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(lambda b=bucket: _clear(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "copied-part-digest"}]}
    )

    content = b"".join(f"row {n:05d}|amount={n * 7 % 1000}\n".encode() for n in range(1500))
    s3.put_object(Bucket=bucket, Key="exports/rows.csv", Body=content)

    key = "merged/rows.csv"
    upload_id = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C"
    )["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert isinstance(upload_id, str) and re.fullmatch(r"[!-~]+", upload_id), (
        f"CreateMultipartUpload answered an UploadId of type {type(upload_id).__name__} "
        f"and length {len(upload_id) if isinstance(upload_id, str) else 0}, expected a non-empty opaque token"
    )

    copied = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": "exports/rows.csv"},
    )["CopyPartResult"]
    right = _crc32c_b64(content)
    assert copied.get("ChecksumCRC32C") == right, (
        f"the copied part reported ChecksumCRC32C {copied.get('ChecksumCRC32C')!r}, expected {right!r}"
    )
    wrong = _crc32c_b64(content[:-1])
    assert wrong != right, "the truncated content hashed to the same CRC32C"

    got = _refusal(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"], "ChecksumCRC32C": wrong}]},
    ))
    want = ("InvalidPart", "One or more of the specified parts could not be found.  The part may not "
            "have been uploaded, or the specified entity tag may not match the part's entity tag.")
    assert got == want, f"a wrong copied-part CRC32C was answered {got!r}, expected {want!r}"

    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert missing[0] == "404", f"after the refused completion HeadObject answered {missing!r}"
    still = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id).get("Parts", [])
    kept = [(p["PartNumber"], p.get("ChecksumCRC32C")) for p in still]
    assert kept == [(1, right)], f"the open upload lists {kept!r}, expected {[(1, right)]!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"], "ChecksumCRC32C": right}]},
    )
    composite = f"{base64.b64encode(crc32c(base64.b64decode(right)).to_bytes(4, 'big')).decode()}-1"
    assert done.get("ChecksumCRC32C") == composite, (
        f"the accepted completion answered ChecksumCRC32C {done.get('ChecksumCRC32C')!r}, "
        f"expected {composite!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == content, f"the completed object holds {len(body)} bytes, expected {len(content)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
