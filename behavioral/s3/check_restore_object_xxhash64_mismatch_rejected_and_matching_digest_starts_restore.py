"""restore-object-xxhash64-mismatch-rejected-and-matching-digest-starts-restore."""

from __future__ import annotations

import base64
import time

from awscrt import checksums
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-xxhash64-mismatch-rejected-and-matching-digest-starts-restore"
GROUP = "checksums"
SERVICES = ["s3"]

_HEADER = "x-amz-checksum-xxhash64"
_ARCHIVED_KEY = "cold/archive-record.dat"


def _xxh64_b64(data: bytes) -> str:
    """Base64 of the 8-byte XXH64 (seed 0) digest of ``data``."""
    hasher = checksums.XXHash.new_xxhash64()
    hasher.update(data)
    return base64.b64encode(hasher.finalize()).decode()


def _drop(undo, *gone_codes: str):
    """Cleanup calling ``undo``; any error but the named not-found codes propagates."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _restore(s3, bucket: str, *, corrupt: bool) -> dict:
    """RestoreObject whose XXHASH64 header is computed here from the signed request body.

    With ``corrupt`` the digest is of the body with one byte appended, so only its value is wrong.
    """
    sent = {}

    def stamp(request, **_kw) -> None:
        body = request.body if isinstance(request.body, bytes) else request.body.encode()
        sent["body"] = body
        # The headers object appends on assignment, so drop the SDK's own value first.
        del request.headers[_HEADER]
        request.headers[_HEADER] = _xxh64_b64(body + b"!" if corrupt else body)
        sent["digest"] = request.headers[_HEADER]

    event = "before-sign.s3.RestoreObject"
    s3.meta.events.register(event, stamp, unique_id=f"{CHECK}-stamp")
    try:
        out = s3.restore_object(
            Bucket=bucket,
            Key=_ARCHIVED_KEY,
            ChecksumAlgorithm="XXHASH64",
            RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}},
        )
    finally:
        s3.meta.events.unregister(event, unique_id=f"{CHECK}-stamp")
    assert sent.get("body"), "the RestoreObject request carried no XML body to digest"
    return out


def _refusal(fn, what: str):
    """(code, message, HTTP status) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"RestoreObject accepted {what}: {out!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject on a GLACIER object refuses an XXHASH64 that does not match its request body with
    BadDigest and starts no restore; the matching XXHASH64 is accepted and the restore begins.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rx64-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_drop(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    payload = b"archived ledger row\n" * 40
    s3.put_object(Bucket=bucket, Key=_ARCHIVED_KEY, Body=payload, StorageClass="GLACIER")

    got = _refusal(
        lambda: _restore(s3, bucket, corrupt=True), "an XXHASH64 that does not match its body"
    )
    want = ("BadDigest", "The XXHASH64 you specified did not match the calculated checksum.", 400)
    assert got == want, f"RestoreObject with a mismatched XXHASH64: expected {want!r}, got {got!r}"

    head = s3.head_object(Bucket=bucket, Key=_ARCHIVED_KEY)
    assert head.get("StorageClass") == "GLACIER", f"archived object class is {head.get('StorageClass')!r}"
    assert "Restore" not in head, f"the refused RestoreObject left Restore={head.get('Restore')!r}"

    accepted = _restore(s3, bucket, corrupt=False)
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the matching XXHASH64 restore answered HTTP {status!r}, expected 202"

    # The restore marker may lag the 202; a Bulk restore takes hours, so it stays ongoing here.
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _budget_s = min(60.0, left - 30)
    deadline = time.monotonic() + _budget_s
    while True:
        marker = s3.head_object(Bucket=bucket, Key=_ARCHIVED_KEY).get("Restore")
        if marker or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert marker == 'ongoing-request="true"', (
        f"HeadObject after the accepted restore reports Restore={marker!r}, expected an ongoing restore"
    )

    again = _refusal(
        lambda: _restore(s3, bucket, corrupt=False), "a second restore while the first is ongoing"
    )
    want = ("RestoreAlreadyInProgress", "Object restore is already in progress", 409)
    assert again == want, f"a second matching restore while one runs: expected {want!r}, got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
