"""upload-part-wrong-sha512-rejected-and-part-slot-stays-empty."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-wrong-sha512-rejected-and-part-slot-stays-empty"
GROUP = "multipart-checksums"
SERVICES = ["s3"]


def _sha512(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort_upload(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchUpload":
            raise


def _part_numbers(s3, bucket: str, key: str, upload_id: str) -> list:
    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    return [(p["PartNumber"], p.get("ChecksumSHA512")) for p in listed.get("Parts", [])]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An UploadPart whose x-amz-checksum-sha512 is not the digest of its bytes is refused with
    BadDigest and stores no part; the same part sent with its true SHA512 is then accepted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-up512-")
    location = {}
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "intake/batch.dat"
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="SHA512")
    upload_id = upload["UploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _abort_upload(s3, bucket, key, uid))

    payload = b"row-0001,accepted,42\n" * 64
    other = b"row-0001,accepted,43\n" * 64
    true_digest = _sha512(payload)
    other_digest = _sha512(other)
    assert true_digest != other_digest, "the two payload digests unexpectedly collided"

    control = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=other,
        ChecksumSHA512=other_digest,
    )
    assert control.get("ChecksumSHA512") == other_digest, (
        f"part 1 with its own digest echoed {control.get('ChecksumSHA512')!r}, sent {other_digest!r}"
    )

    refused = _refusal(lambda: s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, Body=payload,
        ChecksumSHA512=other_digest,
    ))
    code, message = refused
    assert code == "BadDigest", f"UploadPart with a foreign SHA512 answered code {code!r}, expected BadDigest"
    want = "The SHA512 you specified did not match the calculated checksum."
    assert message == want, f"UploadPart with a foreign SHA512 answered message {message!r}, expected {want!r}"

    after_refusal = _part_numbers(s3, bucket, key, upload_id)
    assert after_refusal == [(1, other_digest)], (
        f"after the refused part 2, ListParts returned {after_refusal!r}; only part 1 should exist"
    )

    accepted = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2, Body=payload,
        ChecksumSHA512=true_digest,
    )
    assert accepted.get("ChecksumSHA512") == true_digest, (
        f"part 2 with its true digest echoed {accepted.get('ChecksumSHA512')!r}, sent {true_digest!r}"
    )
    final = _part_numbers(s3, bucket, key, upload_id)
    assert final == [(1, other_digest), (2, true_digest)], (
        f"after the accepted part 2, ListParts returned {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
