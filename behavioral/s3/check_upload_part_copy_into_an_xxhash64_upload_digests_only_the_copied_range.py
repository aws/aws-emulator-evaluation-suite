"""upload-part-copy-into-an-xxhash64-upload-digests-only-the-copied-range."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-into-an-xxhash64-upload-digests-only-the-copied-range"
GROUP = "checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _xxh64(data: bytes) -> bytes:
    return XXHash.compute_xxhash64(data)


def _enc(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UploadPartCopy into an XXHASH64 upload returns, and ListParts stores, the XXH64 of the copied
    byte range alone; the completed object's checksum joins those range digests with the part count.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxh64copy-").lower()
    _bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    tail = b"|trailer-block|" * 300
    head_len = 5 * _MIB
    source = (bytes(range(7, 250)) * (head_len // 243 + 1))[:head_len] + tail
    s3.put_object(Bucket=bucket, Key="src/blob.bin", Body=source)

    ranges = [(0, head_len - 1), (head_len, len(source) - 1)]
    pieces = [source[a : b + 1] for a, b in ranges]
    raws = [_xxh64(p) for p in pieces]
    assert _xxh64(source) not in raws, "a range digest equals the whole source's; choose other bytes"

    key = "dst/assembled.bin"
    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="XXHASH64")
    upload_id = created["UploadId"]
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 2048, (
        f"CreateMultipartUpload answered UploadId={upload_id!r}, want a non-empty opaque token"
    )
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert created.get("ChecksumType") == "COMPOSITE", (
        f"an XXHASH64 upload answered ChecksumType={created.get('ChecksumType')!r}, want 'COMPOSITE'"
    )

    finished = []
    for number, ((start, end), raw) in enumerate(zip(ranges, raws), start=1):
        copied = s3.upload_part_copy(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
            CopySource={"Bucket": bucket, "Key": "src/blob.bin"},
            CopySourceRange=f"bytes={start}-{end}",
        )["CopyPartResult"]
        assert copied.get("ChecksumXXHASH64") == _enc(raw), (
            f"UploadPartCopy {number} answered ChecksumXXHASH64={copied.get('ChecksumXXHASH64')!r}; "
            f"the XXH64 of bytes {start}-{end} is {_enc(raw)!r}"
        )
        finished.append({"PartNumber": number, "ETag": copied["ETag"], "ChecksumXXHASH64": _enc(raw)})

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    stored = [(p["PartNumber"], p["Size"], p.get("ChecksumXXHASH64")) for p in listed.get("Parts", [])]
    want = [(n, len(p), _enc(r)) for n, (p, r) in enumerate(zip(pieces, raws), start=1)]
    assert stored == want, f"ListParts returned {stored!r}, want {want!r}"

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": finished}
    )

    composite = f"{_enc(_xxh64(b''.join(raws)))}-{len(raws)}"
    got = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    seen = (got.get("ChecksumXXHASH64"), got.get("ChecksumType"), got["ContentLength"])
    assert seen == (composite, "COMPOSITE", len(source)), (
        f"HeadObject answered {seen!r}, want {(composite, 'COMPOSITE', len(source))!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == source, f"the assembled object is {len(body)} bytes that differ from the source"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
