"""complete-composite-crc32c-upload-citing-a-wrong-part-digest-rejected."""
from __future__ import annotations

import base64

from awscrt.checksums import crc32c
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-composite-crc32c-upload-citing-a-wrong-part-digest-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_INVALID_PART = (
    "One or more of the specified parts could not be found.  The part may not have been uploaded, "
    "or the specified entity tag may not match the part's entity tag."
)


def _crc32c_b64(data: bytes) -> str:
    return base64.b64encode(crc32c(data).to_bytes(4, "big")).decode("ascii")


def _bucket(ctx, s3, name: str) -> None:
    args = {"Bucket": name}
    # A LocationConstraint is refused for us-east-1 and required elsewhere.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)


def _drop_bucket(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=name, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success fails the check with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CompleteMultipartUpload on a COMPOSITE CRC32C upload that cites a CRC-32C other than the
    stored part's is refused with InvalidPart and creates no object; the stored digest completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-c32cdone-").lower()
    _bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "uploads/only-part.txt"
    body = b"composite crc32c single part payload\n" * 40
    decoy = body[:-1] + b"?"
    right, wrong = _crc32c_b64(body), _crc32c_b64(decoy)
    assert right != wrong, "the altered bytes share the part's CRC-32C; choose another change"

    created = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C", ChecksumType="COMPOSITE"
    )
    upload_id = created["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 2048, (
        f"CreateMultipartUpload answered UploadId={upload_id!r}, want a non-empty opaque token"
    )
    part = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1, Body=body, ChecksumCRC32C=right
    )
    assert part.get("ChecksumCRC32C") == right, (
        f"UploadPart answered ChecksumCRC32C={part.get('ChecksumCRC32C')!r}, want {right!r}"
    )

    exc = _refused(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"], "ChecksumCRC32C": wrong}]},
    ))
    code, message = exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    assert (code, message) == ("InvalidPart", _INVALID_PART), (
        f"completing with another CRC-32C for part 1 answered {(code, message)!r}"
    )
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the InvalidPart refusal answered HTTP {status!r}, want 400"

    missing = _refused(lambda: s3.head_object(Bucket=bucket, Key=key))
    absent = (missing.response["Error"].get("Code"), missing.response["ResponseMetadata"]["HTTPStatusCode"])
    assert absent == ("404", 404), (
        f"after the refused completion HeadObject answered {absent!r}, want ('404', 404)"
    )
    listed = s3.list_objects_v2(Bucket=bucket, Prefix=key)
    assert listed.get("KeyCount") == 0, (
        f"after the refused completion ListObjectsV2 listed {listed.get('Contents')!r}, want no key"
    )
    still = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    kept = [(p["PartNumber"], p.get("ChecksumCRC32C")) for p in still.get("Parts", [])]
    assert kept == [(1, right)], f"the upload kept parts {kept!r} after the refusal, want {[(1, right)]!r}"

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"], "ChecksumCRC32C": right}]},
    )
    assert done.get("ChecksumType") == "COMPOSITE", (
        f"the accepted completion answered ChecksumType={done.get('ChecksumType')!r}, want 'COMPOSITE'"
    )
    read = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = read["Body"].read()
    assert data == body, f"GetObject returned {len(data)} bytes that differ from the {len(body)} uploaded"
    assert read.get("ChecksumType") == "COMPOSITE", (
        f"GetObject answered ChecksumType={read.get('ChecksumType')!r}, want 'COMPOSITE'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
