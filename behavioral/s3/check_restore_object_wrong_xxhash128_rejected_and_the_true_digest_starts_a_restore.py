"""restore-object-wrong-xxhash128-rejected-and-the-true-digest-starts-a-restore."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-wrong-xxhash128-rejected-and-the-true-digest-starts-a-restore"
GROUP = "checksums"
SERVICES = ["s3"]

_KEY = "vault/quarterly-report.txt"
_ASK = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}


def _xxh128_b64(data: bytes) -> str:
    """The XXH3-128 digest of ``data`` in the base64 form of x-amz-checksum-xxhash128."""
    return base64.b64encode(XXHash.compute_xxhash3_128(data)).decode("ascii")


def _undo(fn, *gone: str):
    """A teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _signed_restore(s3, bucket: str, digest_for):
    """RestoreObject whose x-amz-checksum-xxhash128 header is ``digest_for(serialized body)``."""

    def put_digest(params, **_kwargs) -> None:
        params["headers"]["x-amz-checksum-xxhash128"] = digest_for(params["body"])

    hook = f"{CHECK}-digest"
    s3.meta.events.register("before-call.s3.RestoreObject", put_digest, unique_id=hook)
    try:
        return s3.restore_object(
            Bucket=bucket, Key=_KEY, RestoreRequest=_ASK, ChecksumAlgorithm="XXHASH128"
        )
    finally:
        s3.meta.events.unregister("before-call.s3.RestoreObject", unique_id=hook)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject checks its request body against the XXHASH128 it is sent: a digest of other
    bytes is refused with BadDigest and starts nothing, and the body's true digest starts a restore.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxhrestore-")
    ctx.on_cleanup(_undo(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_KEY, Body=b"revenue,cost\n12,7\n" * 16, StorageClass="GLACIER")
    archived = s3.head_object(Bucket=bucket, Key=_KEY)
    assert archived.get("StorageClass") == "GLACIER", (
        f"the object was stored as {archived.get('StorageClass')!r}, expected GLACIER"
    )

    code, message, status = _refusal(lambda: _signed_restore(s3, bucket, lambda body: _xxh128_b64(body + b"\n")))
    assert (code, message) == (
        "BadDigest", "The XXHASH128 you specified did not match the calculated checksum."
    ), f"RestoreObject with the XXHASH128 of its body plus a newline gave {(code, message)!r}"
    assert status == 400, f"the BadDigest refusal came back with HTTP {status!r}, expected 400"

    untouched = s3.head_object(Bucket=bucket, Key=_KEY)
    assert "Restore" not in untouched, (
        f"the refused restore still left Restore={untouched.get('Restore')!r} on the object"
    )

    accepted = _signed_restore(s3, bucket, _xxh128_b64)
    answered = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert answered == 202, f"RestoreObject with the body's true XXHASH128 answered HTTP {answered!r}"

    restoring = s3.head_object(Bucket=bucket, Key=_KEY)
    marker = restoring.get("Restore", "")
    assert marker.startswith('ongoing-request="'), (
        f"after the accepted restore HeadObject reported Restore={restoring.get('Restore')!r}"
    )
    assert restoring.get("StorageClass") == "GLACIER", (
        f"a restore must leave the object archived, HeadObject says {restoring.get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
