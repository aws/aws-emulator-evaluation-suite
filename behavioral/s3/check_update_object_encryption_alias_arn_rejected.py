"""update-object-encryption-alias-arn-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-object-encryption-alias-arn-rejected"
GROUP = "server-side-encryption"
SERVICES = ["s3"]

_BODY = b"quarterly-report: revenue rows follow\n" * 32


def _fault(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _undo(action, *gone: str):
    """Run ``action``; only the listed not-found codes count as already removed."""
    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every version and marker in ``bucket``, then the bucket itself."""
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion after the shortest waiting period AWS allows."""
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateObjectEncryption refuses an alias ARN for SSE-KMS and leaves the object on SSE-S3;
    the key's own ARN then re-encrypts it in place with its bytes and ETag unchanged.
    """
    s3 = ctx.client("s3")
    kms = ctx.client("kms")

    key = kms.create_key(
        Description="sim2real object re-encryption target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    # Registered first so it runs last, once the bucket and its objects are gone.
    ctx.on_cleanup(_undo(lambda k=key["KeyId"]: _retire_key(kms, k), "NotFoundException"))

    alias_name = "alias/" + ctx.unique_name("sim2real-reenc-")
    kms.create_alias(AliasName=alias_name, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_undo(lambda a=alias_name: kms.delete_alias(AliasName=a), "NotFoundException"))
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias_name}"

    bucket = ctx.unique_name("sim2real-reenc-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_undo(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))

    obj = "reports/q3.csv"
    put = s3.put_object(Bucket=bucket, Key=obj, Body=_BODY)
    assert put.get("ServerSideEncryption") == "AES256", (
        f"a new object in a default bucket reported {put.get('ServerSideEncryption')!r}, "
        "expected 'AES256'"
    )
    etag = put["ETag"]

    got = _fault(lambda: s3.update_object_encryption(
        Bucket=bucket, Key=obj, ObjectEncryption={"SSEKMS": {"KMSKeyArn": alias_arn}},
    ))
    want = (
        "InvalidRequest",
        "Invalid KMS Key ARN format. You must provide the full KMS Key ARN to make an "
        "UpdateObjectEncryption request",
    )
    assert got == want, f"an alias ARN as KMSKeyArn answered {got!r}, expected {want!r}"

    held = s3.head_object(Bucket=bucket, Key=obj)
    assert held.get("ServerSideEncryption") == "AES256" and "SSEKMSKeyId" not in held, (
        "a refused update changed the object's encryption to "
        f"{held.get('ServerSideEncryption')!r} with key {'present' if 'SSEKMSKeyId' in held else 'absent'}"
    )

    # Legal neighbour: the same key named by its key ARN is accepted.
    s3.update_object_encryption(
        Bucket=bucket, Key=obj, ObjectEncryption={"SSEKMS": {"KMSKeyArn": key_arn}},
    )
    after = s3.head_object(Bucket=bucket, Key=obj)
    assert after.get("ServerSideEncryption") == "aws:kms", (
        f"after the update the object reports {after.get('ServerSideEncryption')!r}, expected 'aws:kms'"
    )
    assert after.get("SSEKMSKeyId") == key_arn, (
        "after the update SSEKMSKeyId does not name the key the check created "
        f"({'absent' if 'SSEKMSKeyId' not in after else 'another key'})"
    )
    assert after["ETag"] == etag, f"re-encryption changed the ETag from {etag!r} to {after['ETag']!r}"
    body = s3.get_object(Bucket=bucket, Key=obj)["Body"].read()
    assert body == _BODY, f"the re-encrypted object reads back {len(body)} bytes, expected {len(_BODY)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
