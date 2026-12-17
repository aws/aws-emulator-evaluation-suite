"""annotation-rewrite-with-a-wrong-md5-checksum-rejected-and-the-prior-payload-kept."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-rewrite-with-a-wrong-md5-checksum-rejected-and-the-prior-payload-kept"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _refused(call) -> tuple:
    """``(code, message)`` from the ClientError ``call`` raises; raises if it succeeds."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete each object of the unversioned bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Rewriting an annotation with ChecksumAlgorithm MD5 and the MD5 of other bytes is refused with
    BadDigest and leaves the earlier payload and its MD5 in place; the true MD5 then replaces it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annmd5-")
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "scans/2048x1536/frame-42.raw"
    s3.put_object(Bucket=bucket, Key=key, Body=bytes(range(256)) * 4)

    first = b"status=queued; owner=imaging"
    second = b"status=classified; label=cloud-cover"
    decoy = b"status=classified; label=clear-sky"

    v1 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="pipeline-state", AnnotationPayload=first,
        ChecksumAlgorithm="MD5", ChecksumMD5=_md5_b64(first),
    )
    assert v1.get("ChecksumMD5") == _md5_b64(first), (
        f"the first write answered ChecksumMD5={v1.get('ChecksumMD5')!r}, want {_md5_b64(first)!r}"
    )

    got = _refused(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="pipeline-state", AnnotationPayload=second,
        ChecksumAlgorithm="MD5", ChecksumMD5=_md5_b64(decoy),
    ))
    algorithm = "MD5"
    expected = ("BadDigest", f"The {algorithm} you specified did not match the calculated checksum.")
    assert got == expected, (
        f"a rewrite carrying the MD5 of other bytes was answered {got!r}, want {expected!r}"
    )

    kept = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="pipeline-state", ChecksumMode="ENABLED")
    kept_body = kept["AnnotationPayload"].read()
    assert kept_body == first, f"after the refused rewrite the annotation reads {kept_body!r}, want {first!r}"
    assert kept.get("ChecksumMD5") == _md5_b64(first), (
        f"after the refused rewrite ChecksumMD5 is {kept.get('ChecksumMD5')!r}, want {_md5_b64(first)!r}"
    )

    v2 = s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="pipeline-state", AnnotationPayload=second,
        ChecksumAlgorithm="MD5", ChecksumMD5=_md5_b64(second),
    )
    assert v2.get("ChecksumMD5") == _md5_b64(second), (
        f"the corrected rewrite answered ChecksumMD5={v2.get('ChecksumMD5')!r}, want {_md5_b64(second)!r}"
    )
    now = s3.get_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="pipeline-state", ChecksumMode="ENABLED")
    now_body = now["AnnotationPayload"].read()
    assert now_body == second, f"the corrected rewrite reads {now_body!r}, want {second!r}"
    assert now.get("ChecksumMD5") == _md5_b64(second), (
        f"the corrected rewrite reports ChecksumMD5={now.get('ChecksumMD5')!r}, want {_md5_b64(second)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
