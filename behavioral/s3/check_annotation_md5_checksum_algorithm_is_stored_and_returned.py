"""annotation-md5-checksum-algorithm-is-stored-and-returned."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-md5-checksum-algorithm-is-stored-and-returned"
GROUP = "object_annotations"
SERVICES = ["s3"]


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for entry in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` of the refusal ``fn`` draws; a success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"),
                err.get("Message"))
    raise AssertionError(f"PutObjectAnnotation with a wrong MD5 was accepted: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """With ChecksumAlgorithm MD5, PutObjectAnnotation hashes the payload: an MD5 of other bytes is
    refused with 400 BadDigest and stores nothing; the true MD5 is stored and returned on read.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-annmd5-")
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "simparity-check", "Value": CHECK}]}
    )

    key = "catalog/item.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"object body under annotation")

    payloads = {
        "review-notes": b'{"reviewer": "first", "score": 4}',
        "lineage": b"source=ingest; stage=normalised; rows=1200",
    }
    wrong = _md5_b64(payloads["review-notes"] + b" ")
    assert wrong != _md5_b64(payloads["review-notes"]), "the altered payload's MD5 collided"
    status, code, message = _refusal(lambda: s3.put_object_annotation(
        Bucket=bucket, Key=key, AnnotationName="review-notes",
        AnnotationPayload=payloads["review-notes"], ChecksumAlgorithm="MD5", ChecksumMD5=wrong,
    ))
    assert (status, code, message) == (
        400, "BadDigest", "The MD5 you specified did not match the calculated checksum."
    ), f"an annotation with a mismatched MD5 drew {(status, code, message)!r}"

    listed = s3.list_object_annotations(Bucket=bucket, Key=key).get("Annotations", [])
    names = [a["AnnotationName"] for a in listed]
    assert names == [], f"after the refused put ListObjectAnnotations named {names!r}"

    sent = {}
    for name, payload in payloads.items():
        value = _md5_b64(payload)
        put = s3.put_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, AnnotationPayload=payload,
            ChecksumAlgorithm="MD5", ChecksumMD5=value,
        )
        echoed = put.get("ChecksumMD5")
        assert echoed == value, (
            f"PutObjectAnnotation {name!r} echoed ChecksumMD5={echoed!r}, sent {value!r}"
        )
        sent[name] = value

    for name, payload in payloads.items():
        got = s3.get_object_annotation(
            Bucket=bucket, Key=key, AnnotationName=name, ChecksumMode="ENABLED"
        )
        body = got["AnnotationPayload"].read()
        assert body == payload, f"annotation {name!r} returned {body!r}, wrote {payload!r}"
        stored = got.get("ChecksumMD5")
        assert stored == sent[name], (
            f"GetObjectAnnotation {name!r} returned ChecksumMD5={stored!r}, expected the MD5 of "
            f"its payload {sent[name]!r}"
        )
        default = got.get("ChecksumCRC64NVME")
        assert default is None, (
            f"annotation {name!r} written with MD5 also returned ChecksumCRC64NVME={default!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
