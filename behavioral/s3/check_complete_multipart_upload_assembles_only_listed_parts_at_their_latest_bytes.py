"""complete-multipart-upload-assembles-only-listed-parts-at-their-latest-bytes."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-upload-assembles-only-listed-parts-at-their-latest-bytes"
GROUP = "multipart"
SERVICES = ["s3"]

FIVE_MIB = 5 * 1024 * 1024


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return runner


def _empty_and_drop(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-mpasm-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _md5(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CompleteMultipartUpload builds the object from exactly the listed parts, each at the bytes of
    its latest upload: a re-uploaded part number replaces its earlier bytes, and an unlisted part
    is discarded with the upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPart.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "assembled/object.bin"

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        "NoSuchUpload",
    ))

    first_draft = bytes([0x41]) * FIVE_MIB
    final_one = bytes(range(256)) * (FIVE_MIB // 256)
    two = b"second part, the last one listed\n" * 7
    three = b"third part, uploaded but never listed\n" * 5

    draft_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                               Body=first_draft)["ETag"]
    one_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
                             Body=final_one)["ETag"]
    two_tag = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=2,
                             Body=two)["ETag"]
    s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=3, Body=three)

    assert draft_tag == f'"{hashlib.md5(first_draft).hexdigest()}"', f"draft part ETag {draft_tag!r}"
    assert one_tag == f'"{hashlib.md5(final_one).hexdigest()}"', f"re-uploaded part ETag {one_tag!r}"

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    seen = [(p["PartNumber"], p["ETag"], p["Size"]) for p in listed]
    assert [n for n, _, _ in seen] == [1, 2, 3], f"ListParts part numbers {[n for n, _, _ in seen]!r}"
    assert seen[0][1:] == (one_tag, len(final_one)), (
        f"part 1 lists as {seen[0][1:]!r}, expected the re-upload {(one_tag, len(final_one))!r}"
    )

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": one_tag},
                                   {"PartNumber": 2, "ETag": two_tag}]},
    )
    composite = f'"{hashlib.md5(_md5(final_one) + _md5(two)).hexdigest()}-2"'
    assert done["ETag"] == composite, f"completed ETag {done['ETag']!r}, expected {composite!r}"

    whole = final_one + two
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert len(body) == len(whole), f"object is {len(body)} bytes, expected {len(whole)}"
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(whole).hexdigest(), (
        "object bytes differ from re-uploaded part 1 followed by part 2"
    )
    assert three not in body and body[:16] != first_draft[:16], (
        "object carries bytes of the replaced draft or of the unlisted part 3"
    )

    head = s3.head_object(Bucket=bucket, Key=key, PartNumber=2)
    assert (head["PartsCount"], head["ContentLength"]) == (2, len(two)), (
        f"HeadObject part 2 reports {(head.get('PartsCount'), head.get('ContentLength'))!r}, "
        f"expected {(2, len(two))!r}"
    )
    tail = s3.get_object(Bucket=bucket, Key=key, PartNumber=2)["Body"].read()
    assert tail == two, f"GetObject PartNumber=2 returned {len(tail)} bytes not equal to part 2"

    got = _refusal(lambda: s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id))
    assert got == ("NoSuchUpload", "The specified upload does not exist. The upload ID may be "
                   "invalid, or the upload may have been aborted or completed."), (
        f"ListParts on the completed upload gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
