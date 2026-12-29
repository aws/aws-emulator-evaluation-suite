"""complete-xxhash64-upload-citing-the-whole-source-digest-for-a-ranged-copy-rejected."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-xxhash64-upload-citing-the-whole-source-digest-for-a-ranged-copy-rejected"
GROUP = "checksums"
SERVICES = ["s3"]

_INVALID_PART = (
    "One or more of the specified parts could not be found.  The part may not have been uploaded, "
    "or the specified entity tag may not match the part's entity tag."
)


def _xxh64_b64(data: bytes) -> str:
    return base64.b64encode(XXHash.compute_xxhash64(data)).decode("ascii")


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
    """Completing an XXHASH64 upload whose ranged UploadPartCopy part is cited with the whole
    source's XXH64 is refused with InvalidPart; the copied range's own XXH64 completes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxh64rng-").lower()
    _bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    source = b"".join(f"record {i:05d};".encode() for i in range(400))
    s3.put_object(Bucket=bucket, Key="in/records.txt", Body=source)
    start, end = 130, 2599
    piece = source[start : end + 1]
    whole, own = _xxh64_b64(source), _xxh64_b64(piece)
    assert whole != own, "the range and the source share an XXH64; choose another range"

    key = "out/slice.txt"
    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="XXHASH64")
    upload_id = created["UploadId"]
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 2048, (
        f"CreateMultipartUpload answered UploadId={upload_id!r}, want a non-empty opaque token"
    )
    copied = s3.upload_part_copy(
        Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": "in/records.txt"}, CopySourceRange=f"bytes={start}-{end}",
    )["CopyPartResult"]
    assert copied.get("ChecksumXXHASH64") == own, (
        f"UploadPartCopy answered ChecksumXXHASH64={copied.get('ChecksumXXHASH64')!r}, "
        f"the copied range's XXH64 is {own!r}"
    )

    exc = _refused(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"], "ChecksumXXHASH64": whole}]},
    ))
    code, message = exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    assert (code, message) == ("InvalidPart", _INVALID_PART), (
        f"completing with the whole source's XXH64 for part 1 answered {(code, message)!r}"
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
    kept = [(p["PartNumber"], p.get("Size"), p.get("ChecksumXXHASH64")) for p in still.get("Parts", [])]
    assert kept == [(1, len(piece), own)], (
        f"the upload kept parts {kept!r} after the refusal, want {[(1, len(piece), own)]!r}"
    )

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": copied["ETag"], "ChecksumXXHASH64": own}]},
    )
    read = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    data = read["Body"].read()
    assert data == piece, f"the completed object is {len(data)} bytes that differ from the copied range"
    assert read.get("ChecksumXXHASH64") == f"{_xxh64_b64(base64.b64decode(own))}-1", (
        f"GetObject answered ChecksumXXHASH64={read.get('ChecksumXXHASH64')!r}, want the one-part composite"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
