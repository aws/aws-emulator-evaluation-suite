"""annotation-rewrite-with-a-mismatched-crc64nvme-rejected."""
from __future__ import annotations

import base64

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-rewrite-with-a-mismatched-crc64nvme-rejected"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _crc64nvme(data: bytes) -> str:
    return base64.b64encode(checksums.crc64nvme(data).to_bytes(8, "big")).decode("ascii")


def _make_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _expect_refusal(fn, code: str, message: str, context: str) -> None:
    """Assert ``fn`` is refused with exactly ``code`` and ``message``; a success fails too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert got == (code, message), f"{context} answered {got!r}, want {(code, message)!r}"
        return
    raise AssertionError(f"{context} was accepted, expected {code}: {result!r}")


def _read(s3, bucket: str, key: str, name: str) -> tuple:
    got = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
    )
    return got["AnnotationPayload"].read(), got.get("ChecksumCRC64NVME")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An annotation rewrite whose ChecksumCRC64NVME is not its payload's is refused with BadDigest
    and leaves the stored payload and checksum as they were; the true digest replaces them.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annbadcrc-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "media/clip-0193.mov"
    s3.put_object(Bucket=bucket, Key=key, Body=b"\x00\x00\x00\x18ftypqt  placeholder")
    name = "transcript-status"

    original = b"status: draft; language: en; reviewer: none"
    s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=original,
        ChecksumCRC64NVME=_crc64nvme(original),
    )
    assert _read(s3, bucket, key, name) == (original, _crc64nvme(original)), (
        f"the first annotation reads back as {_read(s3, bucket, key, name)!r}"
    )

    update = b"status: final; language: en; reviewer: desk-2"
    _expect_refusal(
        lambda: s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=update,
            ChecksumCRC64NVME=_crc64nvme(original),
        ),
        "BadDigest", "The CRC64NVME you specified did not match the calculated checksum.",
        "a rewrite sent with the previous payload's CRC64NVME",
    )
    kept = _read(s3, bucket, key, name)
    assert kept == (original, _crc64nvme(original)), (
        f"after the refused rewrite the annotation reads {kept!r}, want the original payload and "
        f"its checksum {_crc64nvme(original)!r}"
    )
    listed = [a["AnnotationName"] for a in
              s3.list_object_annotations(Bucket=bucket, Key=key)["Annotations"]]
    assert listed == [name], f"after the refusal the object lists annotations {listed!r}"

    accepted = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=update,
        ChecksumCRC64NVME=_crc64nvme(update),
    )
    assert accepted.get("ChecksumCRC64NVME") == _crc64nvme(update), (
        f"the rewrite with its true digest returned {accepted.get('ChecksumCRC64NVME')!r}"
    )
    replaced = _read(s3, bucket, key, name)
    assert replaced == (update, _crc64nvme(update)), (
        f"the accepted rewrite reads back as {replaced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
