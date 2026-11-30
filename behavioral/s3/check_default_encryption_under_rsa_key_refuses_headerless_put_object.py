"""default-encryption-under-rsa-key-refuses-headerless-put-object."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-encryption-under-rsa-key-refuses-headerless-put-object"
GROUP = "encryption"
SERVICES = ["s3"]

_PAYLOAD = b"a write that names no encryption of its own\n"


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
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _key(kms, ctx, spec: str) -> str:
    """An encrypt/decrypt key of ``spec`` whose 7-day deletion is registered as it is made."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage="ENCRYPT_DECRYPT",
        Description=ctx.unique_name("sim2real-defenc-rsa-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "defenc-rsa"}],
    )["KeyMetadata"]
    _on_cleanup(ctx, _teardown(
        lambda k=meta["KeyId"]: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return meta["Arn"]


def _default(key_arn: str) -> dict:
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}}]}


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A default encryption rule naming an RSA key is stored as written; a PutObject carrying no
    encryption headers is then refused and stores nothing until the rule names a symmetric key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    rsa_arn = _key(kms, ctx, "RSA_2048")
    sym_arn = _key(kms, ctx, "SYMMETRIC_DEFAULT")

    bucket = ctx.unique_name("sim2real-defenc-rsa-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    _on_cleanup(ctx, _teardown(lambda: _empty_then_delete(s3, bucket), "NoSuchBucket"))

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_default(rsa_arn))
    rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
    applied = rule["ApplyServerSideEncryptionByDefault"]
    assert applied.get("SSEAlgorithm") == "aws:kms", f"default algorithm read back as {applied!r}"
    assert applied.get("KMSMasterKeyID") == rsa_arn, (
        "the default rule does not name the RSA key it was given: "
        f"{'absent' if applied.get('KMSMasterKeyID') is None else 'another key'}"
    )

    key = "inbox/no-headers.txt"
    got = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD))
    expected = ("KMS.InvalidKeyUsageException", "You cannot generate a data key with an asymmetric CMK")
    assert got == expected, f"headerless PutObject under an RSA default: expected {expected!r}, got {got!r}"
    head = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert head[0] == "404", f"the refused PutObject left an object: HeadObject gave {head!r}"

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_default(sym_arn))
    put = s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD)
    assert put.get("SSEKMSKeyId") == sym_arn, (
        "the headerless PutObject after the fix was not encrypted under the symmetric default key"
    )
    obj = s3.get_object(Bucket=bucket, Key=key)
    data = obj["Body"].read()
    assert data == _PAYLOAD, f"GetObject returned {data!r}, expected the bytes written"
    assert obj.get("ServerSideEncryption") == "aws:kms", (
        f"the stored object reports encryption {obj.get('ServerSideEncryption')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
