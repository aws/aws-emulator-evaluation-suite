"""delete-objects-wrong-crc64nvme-body-checksum-rejected-and-keys-survive."""

from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-wrong-crc64nvme-body-checksum-rejected-and-keys-survive"
GROUP = "request-checksum"
SERVICES = ["s3"]

_KEYS = ("ledger/alpha.txt", "ledger/beta.txt")

# CRC-64/NVME: reflected polynomial 0x9A6C9329AC4BC9B5, all-ones init and final xor.
_POLY = 0x9A6C9329AC4BC9B5
_MASK = 0xFFFFFFFFFFFFFFFF
_TABLE = []
for _n in range(256):
    _v = _n
    for _ in range(8):
        _v = (_v >> 1) ^ (_POLY if _v & 1 else 0)
    _TABLE.append(_v)


def _crc64nvme_b64(data: bytes) -> str:
    """Base64 of the big-endian CRC-64/NVME of ``data``, the x-amz-checksum-crc64nvme form."""
    reg = _MASK
    for octet in data:
        reg = (reg >> 8) ^ _TABLE[(reg ^ octet) & 0xFF]
    return base64.b64encode((reg ^ _MASK).to_bytes(8, "big")).decode()


def _gone(fn, *codes: str):
    """Run a teardown step, treating only the listed not-found codes as already done."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            _gone(lambda k=item["Key"]: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey")
    _gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _delete_with_digest(s3, bucket: str, spoil: bool) -> tuple[dict, str]:
    """DeleteObjects for both keys, carrying a CRC64NVME computed here over the serialized body.

    With ``spoil`` the digest is taken over the body plus one extra byte, so it is well formed
    but wrong. Returns the response (or raises) and the digest that was sent.
    """
    sent = {}

    def inject(params, **_kwargs):
        body = params["body"]
        digest = _crc64nvme_b64(body + b"!" if spoil else body)
        params["headers"]["x-amz-checksum-crc64nvme"] = digest
        sent["digest"] = digest

    hook = "before-call.s3.DeleteObjects"
    s3.meta.events.register(hook, inject, unique_id=CHECK)
    try:
        resp = s3.delete_objects(
            Bucket=bucket,
            ChecksumAlgorithm="CRC64NVME",
            Delete={"Objects": [{"Key": k} for k in _KEYS]},
        )
    finally:
        s3.meta.events.unregister(hook, unique_id=CHECK)
    return resp, sent["digest"]


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteObjects body whose x-amz-checksum-crc64nvme does not match it is refused with
    BadDigest and deletes nothing; the same request with the matching digest deletes both keys.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dobj-crc64-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=f"entry {key}".encode())

    code, message, status = _refusal(lambda: _delete_with_digest(s3, bucket, spoil=True))
    assert (code, message) == (
        "BadDigest", "The CRC64NVME you specified did not match the calculated checksum."
    ), f"a mismatched CRC64NVME on the DeleteObjects body gave {(code, message)!r}"
    assert status == 400, f"BadDigest came back with HTTP {status!r}, expected 400"

    for key in _KEYS:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body == f"entry {key}".encode(), (
            f"after the refused delete {key!r} reads {body!r}; the refused request must delete nothing"
        )

    resp, digest = _delete_with_digest(s3, bucket, spoil=False)
    assert len(base64.b64decode(digest)) == 8, f"the CRC64NVME sent decodes to {digest!r}, not 8 bytes"
    deleted = sorted(d["Key"] for d in resp.get("Deleted", []))
    assert deleted == sorted(_KEYS), f"the matching digest deleted {deleted!r}, expected {sorted(_KEYS)!r}"
    assert resp.get("Errors", []) == [], f"the matching digest reported per-key errors {resp['Errors']!r}"

    left = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in p.get("Contents", [])]
    assert left == [], f"the bucket still lists {left!r} after the accepted delete"
    for key in _KEYS:
        code, _message, status = _refusal(lambda k=key: s3.head_object(Bucket=bucket, Key=k))
        assert status == 404, f"HeadObject on deleted {key!r} gave HTTP {status!r} ({code!r}), expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
