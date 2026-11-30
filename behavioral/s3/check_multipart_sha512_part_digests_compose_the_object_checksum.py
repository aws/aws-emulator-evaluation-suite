"""multipart-sha512-part-digests-compose-the-object-checksum."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-sha512-part-digests-compose-the-object-checksum"
GROUP = "multipart-checksums"
SERVICES = ["s3"]

_MIB = 1024 * 1024


def _b64_sha512(data: bytes) -> str:
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def _empty_and_delete(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; a missing bucket is gone."""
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


def _abort(s3, bucket: str, key: str, upload_id: str) -> None:
    """Abort the upload; one already completed or aborted answers NoSuchUpload."""
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchUpload":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each SHA512 part keeps the digest of its bytes, and the completed object's checksum is the
    SHA512 of the concatenated part digests: suffixed with the part count on Complete and GetObject,
    bare in GetObjectAttributes, which also lists each part's own digest.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mp512-")
    config = {}
    if ctx.region != "us-east-1":
        config["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/ledger.bin"
    first = bytes(range(256)) * (5 * _MIB // 256)
    second = b"closing ledger segment\n" * 40
    parts_data = [first, second]

    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="SHA512")
    upload_id = created["UploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _abort(s3, bucket, key, uid))
    assert created.get("ChecksumAlgorithm") == "SHA512", (
        f"CreateMultipartUpload reported ChecksumAlgorithm {created.get('ChecksumAlgorithm')!r}"
    )

    completed = []
    for number, data in enumerate(parts_data, start=1):
        part = s3.upload_part(
            Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number, Body=data,
            ChecksumAlgorithm="SHA512",
        )
        want = _b64_sha512(data)
        assert part.get("ChecksumSHA512") == want, (
            f"UploadPart {number} returned ChecksumSHA512 {part.get('ChecksumSHA512')!r}, "
            f"expected {want!r} computed over its {len(data)} bytes"
        )
        completed.append({"PartNumber": number, "ETag": part["ETag"], "ChecksumSHA512": want})

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)
    assert listed.get("ChecksumAlgorithm") == "SHA512", (
        f"ListParts reported ChecksumAlgorithm {listed.get('ChecksumAlgorithm')!r}"
    )
    seen = [(p["PartNumber"], p.get("ChecksumSHA512")) for p in listed.get("Parts", [])]
    expected_parts = [(p["PartNumber"], p["ChecksumSHA512"]) for p in completed]
    assert seen == expected_parts, f"ListParts returned {seen!r}, expected {expected_parts!r}"

    raw = b"".join(hashlib.sha512(d).digest() for d in parts_data)
    composite = f"{_b64_sha512(raw)}-{len(parts_data)}"
    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload={"Parts": completed},
    )
    assert done.get("ChecksumSHA512") == composite, (
        f"CompleteMultipartUpload returned ChecksumSHA512 {done.get('ChecksumSHA512')!r}, "
        f"expected {composite!r}"
    )
    assert done.get("ChecksumType") == "COMPOSITE", (
        f"CompleteMultipartUpload returned ChecksumType {done.get('ChecksumType')!r}"
    )

    attrs = s3.get_object_attributes(
        Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "ObjectParts", "ObjectSize"],
    )
    # GetObjectAttributes reports the composite digest without the part-count suffix.
    bare = _b64_sha512(raw)
    want_attr = {"ChecksumSHA512": bare, "ChecksumType": "COMPOSITE"}
    assert attrs.get("Checksum") == want_attr, (
        f"GetObjectAttributes Checksum was {attrs.get('Checksum')!r}, expected {want_attr!r}"
    )
    total = sum(len(d) for d in parts_data)
    assert attrs.get("ObjectSize") == total, (
        f"GetObjectAttributes ObjectSize {attrs.get('ObjectSize')!r}, expected {total}"
    )
    attr_parts = [(p["PartNumber"], p.get("ChecksumSHA512"))
                  for p in attrs.get("ObjectParts", {}).get("Parts", [])]
    assert attr_parts == expected_parts, (
        f"GetObjectAttributes ObjectParts were {attr_parts!r}, expected {expected_parts!r}"
    )

    got = s3.get_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    body = got["Body"].read()
    assert body == first + second, (
        f"GetObject returned {len(body)} bytes not equal to the {total} uploaded"
    )
    assert got.get("ChecksumSHA512") == composite, (
        f"GetObject with ChecksumMode returned ChecksumSHA512 {got.get('ChecksumSHA512')!r}, "
        f"expected {composite!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
