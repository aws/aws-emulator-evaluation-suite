"""get-object-attributes-reports-each-crc32c-part-digest-of-a-composite-upload."""
from __future__ import annotations

import base64

from awscrt.checksums import crc32c
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-attributes-reports-each-crc32c-part-digest-of-a-composite-upload"
GROUP = "checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _digest(data: bytes) -> bytes:
    """The CRC-32C of ``data`` as the four big-endian bytes S3 encodes."""
    return crc32c(data).to_bytes(4, "big")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A COMPOSITE CRC32C multipart object lists each part's CRC-32C and size in ObjectParts; its
    checksum, the CRC-32C of the joined part digests, has no part-count suffix in
    GetObjectAttributes and a "-2" suffix on HeadObject.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectAttributes.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-c32cparts-").lower()
    _bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/segments.dat"
    first = (b"segment-one:" + bytes(range(200))) * (5 * _MIB // 212 + 1)
    first = first[: 5 * _MIB]
    second = b"segment-two tail " * 700
    parts = [first, second]
    raws = [_digest(p) for p in parts]
    assert raws[0] != raws[1], "the two parts share a CRC-32C; choose other bytes"

    created = s3.create_multipart_upload(
        Bucket=bucket, Key=key, ChecksumAlgorithm="CRC32C", ChecksumType="COMPOSITE"
    )
    upload_id = created["UploadId"]
    assert isinstance(upload_id, str) and 1 <= len(upload_id) <= 2048, (
        f"CreateMultipartUpload answered UploadId={upload_id!r}, want a non-empty opaque token"
    )
    ctx.on_cleanup(lambda u=upload_id: _abort(s3, bucket, key, u))
    assert (created.get("ChecksumAlgorithm"), created.get("ChecksumType")) == ("CRC32C", "COMPOSITE"), (
        f"CreateMultipartUpload answered {(created.get('ChecksumAlgorithm'), created.get('ChecksumType'))!r}"
    )

    finished = []
    for number, (body, raw) in enumerate(zip(parts, raws), start=1):
        sent = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=body,
            ChecksumCRC32C=_enc(raw),
        )
        assert sent.get("ChecksumCRC32C") == _enc(raw), (
            f"UploadPart {number} answered ChecksumCRC32C={sent.get('ChecksumCRC32C')!r}, "
            f"its bytes give {_enc(raw)!r}"
        )
        finished.append({"PartNumber": number, "ETag": sent["ETag"], "ChecksumCRC32C": _enc(raw)})

    s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": finished}
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["ObjectParts", "Checksum", "ObjectSize"]
    )
    joined = _enc(_digest(b"".join(raws)))
    summary = attrs.get("Checksum") or {}
    got = (summary.get("ChecksumCRC32C"), summary.get("ChecksumType"), attrs.get("ObjectSize"))
    want = (joined, "COMPOSITE", len(first) + len(second))
    assert got == want, f"GetObjectAttributes Checksum/ObjectSize answered {got!r}, want {want!r}"
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("ChecksumCRC32C") == f"{joined}-{len(parts)}", (
        f"HeadObject answered ChecksumCRC32C={head.get('ChecksumCRC32C')!r}, "
        f"want {joined + '-' + str(len(parts))!r}"
    )

    listing = attrs.get("ObjectParts") or {}
    assert listing.get("TotalPartsCount") == len(parts), (
        f"ObjectParts TotalPartsCount is {listing.get('TotalPartsCount')!r}, want {len(parts)}"
    )
    seen = [(p.get("PartNumber"), p.get("Size"), p.get("ChecksumCRC32C")) for p in listing.get("Parts", [])]
    expect = [(n, len(b), _enc(r)) for n, (b, r) in enumerate(zip(parts, raws), start=1)]
    assert seen == expect, f"ObjectParts listed {seen!r}, want {expect!r}"
    foreign = sorted(
        k for p in listing.get("Parts", []) for k in p if k.startswith("Checksum") and k != "ChecksumCRC32C"
    )
    assert foreign == [], f"ObjectParts reported digests of other algorithms: {foreign!r}"

    whole = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert whole == first + second, (
        f"GetObject returned {len(whole)} bytes that differ from the {len(first) + len(second)} uploaded"
    )


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
