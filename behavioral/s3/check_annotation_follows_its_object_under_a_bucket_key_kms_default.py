"""annotation-follows-its-object-under-a-bucket-key-kms-default."""
from __future__ import annotations

import base64
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-follows-its-object-under-a-bucket-key-kms-default"
GROUP = "annotations"
SERVICES = ["s3"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _undo(fn, *not_found: str):
    """A cleanup running ``fn()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)
    s3.get_waiter("bucket_not_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})


def _retire_key(kms, key_id: str) -> None:
    _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An annotation on an object stored under an S3 Bucket Key by the bucket's SSE-KMS default is
    accepted and reports that object's aws:kms algorithm, the object keeping its key and Bucket
    Key; one on an SSE-S3 object in that bucket reports AES256.
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    key = kms.create_key(Description="sim2real annotation bucket key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = key["Arn"]
    _on_cleanup(ctx, _undo(lambda k=key["KeyId"]: _retire_key(kms, k), "NotFoundException"))

    bucket = ctx.unique_name("sim2real-annbk-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _undo(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": True,
    }]})

    sealed, plain = "cases/sealed.json", "cases/plain.json"
    put = s3.put_object(Bucket=bucket, Key=sealed, Body=b'{"case": 7}')
    assert (put.get("ServerSideEncryption"), put.get("SSEKMSKeyId"), put.get("BucketKeyEnabled")) == (
        "aws:kms", key_arn, True,
    ), "the default-encrypted object was stored with " + repr(
        (put.get("ServerSideEncryption"), put.get("BucketKeyEnabled"),
         put.get("SSEKMSKeyId") == key_arn))
    s3.put_object(Bucket=bucket, Key=plain, Body=b'{"case": 8}', ServerSideEncryption="AES256")

    payloads = {sealed: b'{"state": "held"}', plain: b'{"state": "open"}'}
    for obj, payload in payloads.items():
        s3.put_object_annotation(Bucket=bucket, Key=obj, AnnotationName="review",
                                 AnnotationPayload=payload)

    expected_sse = {sealed: "aws:kms", plain: "AES256"}
    for obj, payload in payloads.items():
        got = s3.get_object_annotation(Bucket=bucket, Key=obj, AnnotationName="review")
        body = got["AnnotationPayload"].read()
        assert body == payload, f"the annotation on {obj!r} read back as {body!r}"
        assert got.get("ServerSideEncryption") == expected_sse[obj], (
            f"the annotation on {obj!r} reported encryption {got.get('ServerSideEncryption')!r}, "
            f"expected {expected_sse[obj]!r} from its object"
        )
        crc = base64.b64encode(zlib.crc32(payload).to_bytes(4, "big")).decode()
        reported = got["ResponseMetadata"]["HTTPHeaders"].get("x-amz-checksum-crc32")
        assert reported == crc, f"the annotation on {obj!r} reported CRC32 {reported!r}, not {crc!r}"

    head = s3.head_object(Bucket=bucket, Key=sealed)
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head.get("BucketKeyEnabled")) == (
        "aws:kms", key_arn, True,
    ), "annotating the object changed its encryption to " + repr(
        (head.get("ServerSideEncryption"), head.get("BucketKeyEnabled")))

    listed = s3.list_object_annotations(Bucket=bucket, Key=sealed)
    entries = [(a.get("AnnotationName"), a.get("Size")) for a in listed.get("Annotations", [])]
    assert entries == [("review", len(payloads[sealed]))], (
        f"ListObjectAnnotations on the KMS object listed {entries!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
