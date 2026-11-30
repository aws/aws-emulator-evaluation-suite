"""directory-bucket-multipart-crc32-composite-checksum-is-stored-on-the-object."""
from __future__ import annotations

import base64
import zlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-multipart-crc32-composite-checksum-is-stored-on-the-object"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region; IDs name the same physical zone in every account.
_EXPRESS_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}
_KEY = "checksummed.bin"
_MIN_PART = 5 * 1024 * 1024  # every part but the last must be at least 5 MiB


def _crc32_raw(blob: bytes) -> bytes:
    return zlib.crc32(blob).to_bytes(4, "big")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _fill(seed: int, size: int) -> bytes:
    block = bytes((seed * 17 + i * 3) % 256 for i in range(8192))
    return (block * (size // len(block) + 1))[:size]


def _drop_bucket(admin, data, bucket):
    """Abort every open upload, delete every object, then the bucket; NoSuchBucket means gone."""
    try:
        for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        admin.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_directory_bucket(ctx, admin, data):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for Region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbcrc-")
    errors = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            admin.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            errors.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=bucket: _drop_bucket(admin, data, b))
        return bucket
    raise AssertionError(f"no zone accepted a directory bucket: {errors!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CRC32 multipart upload completed on a directory bucket stores the composite checksum,
    CRC32 over the part CRC32s with a -2 suffix, and every later checksum-mode read returns it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-using-multipart-upload.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    admin = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _new_directory_bucket(ctx, admin, data)

    chunks = (_fill(5, _MIN_PART), _fill(9, 3001))
    upload_id = data.create_multipart_upload(Bucket=bucket, Key=_KEY, ChecksumAlgorithm="CRC32")["UploadId"]
    parts = []
    for number, chunk in enumerate(chunks, start=1):
        answer = data.upload_part(
            Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=chunk,
            ChecksumAlgorithm="CRC32",
        )
        assert answer.get("ChecksumCRC32") == _b64(_crc32_raw(chunk)), (
            f"part {number} reported ChecksumCRC32 {answer.get('ChecksumCRC32')!r}, "
            f"want {_b64(_crc32_raw(chunk))!r}"
        )
        parts.append({"PartNumber": number, "ETag": answer["ETag"], "ChecksumCRC32": answer["ChecksumCRC32"]})
    data.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload={"Parts": parts})

    composite = _b64(_crc32_raw(b"".join(_crc32_raw(c) for c in chunks))) + f"-{len(chunks)}"
    head = data.head_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    assert head.get("ChecksumCRC32") == composite, (
        f"HeadObject reported ChecksumCRC32 {head.get('ChecksumCRC32')!r}, want the composite {composite!r}"
    )
    assert head.get("ChecksumType") == "COMPOSITE", f"HeadObject reported ChecksumType {head.get('ChecksumType')!r}"

    got = data.get_object(Bucket=bucket, Key=_KEY, ChecksumMode="ENABLED")
    body = got["Body"].read()
    assert got.get("ChecksumCRC32") == composite, (
        f"GetObject reported ChecksumCRC32 {got.get('ChecksumCRC32')!r}, want {composite!r}"
    )
    assert body == b"".join(chunks), f"the object holds {len(body)} bytes, want {sum(map(len, chunks))}"

    attrs = data.get_object_attributes(Bucket=bucket, Key=_KEY, ObjectAttributes=["Checksum", "ObjectSize"])
    stored = attrs.get("Checksum", {}).get("ChecksumCRC32")
    assert stored == composite, f"GetObjectAttributes reported ChecksumCRC32 {stored!r}, want {composite!r}"
    assert attrs.get("ObjectSize") == len(body), f"GetObjectAttributes ObjectSize was {attrs.get('ObjectSize')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
