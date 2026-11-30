"""restore-object-sha1-request-checksum-leaves-the-stored-checksum-alone."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'restore-object-sha1-request-checksum-leaves-the-stored-checksum-alone'
GROUP = 'checksums'
SERVICES = ['s3']

_DATA = b"cold archive record\n" * 64
_REQUEST = {"Days": 2, "GlacierJobParameters": {"Tier": "Bulk"}}


def _drop_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal_of(call):
    """(status, code, message) of the refused call; success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"a second restore of the same object was accepted: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject with ChecksumAlgorithm SHA1 starts the restore of a GLACIER object, and the
    request's SHA1 is not stored: the object keeps the SHA256 it was uploaded with and gains no SHA1.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstsha1-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_drop_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/record.log"
    sha256 = base64.b64encode(hashlib.sha256(_DATA).digest()).decode()
    s3.put_object(
        Bucket=bucket, Key=key, Body=_DATA, StorageClass="GLACIER",
        ChecksumAlgorithm="SHA256", ChecksumSHA256=sha256,
    )
    ctx.on_cleanup(_drop_missing(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    sent = []

    def _note(request, **_):
        sent.append((request.headers.get("x-amz-checksum-sha1"), bytes(request.body or b"")))

    hook = "before-sign.s3.RestoreObject"
    s3.meta.events.register(hook, _note)
    try:
        started = s3.restore_object(
            Bucket=bucket, Key=key, ChecksumAlgorithm="SHA1", RestoreRequest=_REQUEST
        )
    finally:
        s3.meta.events.unregister(hook, _note)
    header, body = sent[-1]
    assert header == base64.b64encode(hashlib.sha1(body).digest()).decode(), (
        f"the restore request carried x-amz-checksum-sha1 {header!r}, not the SHA1 of its body"
    )
    assert started["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"RestoreObject answered {started['ResponseMetadata']['HTTPStatusCode']!r}, expected 202"
    )

    head = s3.head_object(Bucket=bucket, Key=key, ChecksumMode="ENABLED")
    assert head.get("Restore") == 'ongoing-request="true"', (
        f"x-amz-restore is {head.get('Restore')!r} after an accepted Bulk restore, expected ongoing"
    )
    assert head.get("StorageClass") == "GLACIER", (
        f"StorageClass is {head.get('StorageClass')!r} during the restore, expected 'GLACIER'"
    )
    assert head.get("ChecksumSHA256") == sha256, (
        f"the object's stored SHA256 reads {head.get('ChecksumSHA256')!r}, expected {sha256!r}"
    )
    assert "ChecksumSHA1" not in head, (
        f"the restore request's SHA1 was stored on the object: {head.get('ChecksumSHA1')!r}"
    )

    attrs = s3.get_object_attributes(Bucket=bucket, Key=key, ObjectAttributes=["Checksum", "StorageClass"])
    assert attrs.get("Checksum") == {"ChecksumSHA256": sha256, "ChecksumType": "FULL_OBJECT"}, (
        f"GetObjectAttributes Checksum is {attrs.get('Checksum')!r}, expected only the uploaded SHA256"
    )

    status, code, message = _refusal_of(lambda: s3.restore_object(
        Bucket=bucket, Key=key, ChecksumAlgorithm="SHA1", RestoreRequest=_REQUEST
    ))
    assert (status, code, message) == (409, "RestoreAlreadyInProgress", "Object restore is already in progress"), (
        f"a second SHA1 restore while the first is ongoing was answered {(status, code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
