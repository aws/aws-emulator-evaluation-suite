"""multipart-encryption-context-with-a-non-string-value-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipart-encryption-context-with-a-non-string-value-rejected"
GROUP = "multipart-encryption"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "multipart-encryption-context"}

#: S3's refusal of an encryption-context header that is not a Base64 JSON string-to-string map.
_NOT_A_STRING_MAP = (
    "The header 'x-amz-server-side-encryption-context' shall be Base64-encoded UTF-8 "
    "string holding JSON which represents a string-string map"
)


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """(Code, Message, ArgumentName) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), err.get("ArgumentName")
    raise AssertionError(f"the call was expected to be refused but opened an upload: {result!r}")


def _b64_json(doc: dict) -> str:
    return base64.b64encode(json.dumps(doc).encode()).decode()


def _drop_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every object, then the bucket; raises on anything left."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _open_uploads(s3, bucket: str, key: str) -> list:
    pages = s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=key)
    return [u["Key"] for page in pages for u in page.get("Uploads", []) if u["Key"] == key]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateMultipartUpload refuses an SSE-KMS encryption context whose JSON maps a key to a
    number, opening no upload, while the same pair as a string is stored on the completed object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key_meta = kms.create_key(
        Description=ctx.unique_name("sim2real-mpu-context-"),
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]
    key_id, key_arn = key_meta["KeyId"], key_meta["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    bucket = ctx.unique_name("sim2real-mpu-ctx-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    _on_cleanup(ctx, _teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    sse = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_arn}

    # Legal neighbour: the same pair with its value as a JSON string.
    good_key = "batch/string-valued.bin"
    body = b"multipart payload under an encryption context\n" * 128
    started = s3.create_multipart_upload(
        Bucket=bucket, Key=good_key, SSEKMSEncryptionContext=_b64_json({"batch": "7"}), **sse
    )
    upload_id = started["UploadId"]
    part = s3.upload_part(Bucket=bucket, Key=good_key, UploadId=upload_id, PartNumber=1, Body=body)
    s3.complete_multipart_upload(
        Bucket=bucket, Key=good_key, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    head = s3.head_object(Bucket=bucket, Key=good_key)
    # HeadObjectOutput does not model the context; S3 returns it as a response header.
    raw = head["ResponseMetadata"]["HTTPHeaders"].get("x-amz-server-side-encryption-context")
    assert raw, "HeadObject of the completed object returned no encryption-context header"
    stored = json.loads(base64.b64decode(raw))
    assert stored.get("batch") == "7", f"the completed object carries encryption context {stored!r}"
    assert head.get("SSEKMSKeyId") == key_arn, "the completed object names a key other than the check's"
    data = s3.get_object(Bucket=bucket, Key=good_key)["Body"].read()
    assert data == body, f"GetObject returned {len(data)} bytes, expected the {len(body)} uploaded"

    # The one change: the value is a JSON number.
    bad_key = "batch/number-valued.bin"
    got = _refused(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key=bad_key, SSEKMSEncryptionContext=_b64_json({"batch": 7}), **sse
    ))
    want = ("InvalidArgument", _NOT_A_STRING_MAP, "x-amz-server-side-encryption-context")
    assert got == want, f"a number-valued encryption context was refused with {got!r}, expected {want!r}"

    opened = _open_uploads(s3, bucket, bad_key)
    assert opened == [], f"the refused CreateMultipartUpload left {len(opened)} upload(s) open"
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="batch/")
    listed = sorted(o["Key"] for page in pages for o in page.get("Contents", []))
    assert listed == [good_key], f"after the refusal the bucket lists {listed!r}, expected only {good_key!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
