"""multipart-md5-part-digests-compose-the-object-checksum."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-md5-part-digests-compose-the-object-checksum"
GROUP = "checksums"
SERVICES = ["s3"]

# Every part but the last must be at least 5 MiB.
_PART_ONE = (b"0123456789abcdef" * 65536) * 5
_PART_TWO = b"closing segment of the archive\n" * 64


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-md5mpu-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A multipart upload created with the MD5 algorithm is COMPOSITE: each part keeps its own MD5,
    and the object's checksum is the MD5 of the concatenated part digests suffixed with the part count.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    key = "archive/bundle.bin"

    created = s3.create_multipart_upload(Bucket=bucket, Key=key, ChecksumAlgorithm="MD5")
    upload_id = created["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id), "NoSuchUpload"))
    assert (created.get("ChecksumAlgorithm"), created.get("ChecksumType")) == ("MD5", "COMPOSITE"), (
        f"CreateMultipartUpload answered algorithm {created.get('ChecksumAlgorithm')!r} and type "
        f"{created.get('ChecksumType')!r}, expected 'MD5' and the default 'COMPOSITE'")

    digests = [hashlib.md5(p).digest() for p in (_PART_ONE, _PART_TWO)]
    parts = []
    for number, (data, digest) in enumerate(zip((_PART_ONE, _PART_TWO), digests), start=1):
        up = s3.upload_part(Bucket=bucket, Key=key, UploadId=upload_id, PartNumber=number,
                            Body=data, ChecksumMD5=_b64(digest))
        assert up.get("ChecksumMD5") == _b64(digest), (
            f"UploadPart {number} answered ChecksumMD5 {up.get('ChecksumMD5')!r}, expected {_b64(digest)!r}")
        parts.append({"PartNumber": number, "ETag": up["ETag"], "ChecksumMD5": _b64(digest)})

    listed = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload_id)["Parts"]
    assert [(p["PartNumber"], p.get("ChecksumMD5")) for p in listed] == [
        (1, _b64(digests[0])), (2, _b64(digests[1]))], f"ListParts reported {listed!r}"

    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id,
                                 MultipartUpload={"Parts": parts})
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    composite = hashlib.md5(b"".join(digests)).digest()
    want = f"{_b64(composite)}-2"
    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert (head.get("ChecksumMD5"), head.get("ChecksumType")) == (want, "COMPOSITE"), (
        f"HeadObject reported ChecksumMD5 {head.get('ChecksumMD5')!r} and type "
        f"{head.get('ChecksumType')!r}, expected {want!r} and 'COMPOSITE'")
    assert head["ETag"].strip('"') == f"{composite.hex()}-2", (
        f"the multipart ETag {head['ETag']!r} is not the hex form of the composite digest {composite.hex()!r}-2")

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["ObjectParts", "ObjectSize"])
    seen = [(p["PartNumber"], p.get("ChecksumMD5"), p["Size"]) for p in attrs["ObjectParts"]["Parts"]]
    assert seen == [(1, _b64(digests[0]), len(_PART_ONE)), (2, _b64(digests[1]), len(_PART_TWO))], (
        f"GetObjectAttributes ObjectParts were {seen!r}")
    assert attrs["ObjectSize"] == len(_PART_ONE) + len(_PART_TWO), (
        f"ObjectSize {attrs['ObjectSize']!r}, expected {len(_PART_ONE) + len(_PART_TWO)}")

    tail = s3.get_object(Bucket=bucket, Key=key, PartNumber=2, ChecksumMode="ENABLED")
    tail_body = tail["Body"].read()
    assert (tail_body, tail.get("ChecksumMD5")) == (_PART_TWO, _b64(digests[1])), (
        f"GetObject PartNumber=2 returned {len(tail_body)} bytes with ChecksumMD5 "
        f"{tail.get('ChecksumMD5')!r}, expected the second part and its own digest {_b64(digests[1])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
