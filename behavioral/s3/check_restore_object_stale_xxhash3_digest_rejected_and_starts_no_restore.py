"""restore-object-stale-xxhash3-digest-rejected-and-starts-no-restore."""
from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-stale-xxhash3-digest-rejected-and-starts-no-restore"
GROUP = "checksums"
SERVICES = ["s3"]

_HEADER = "x-amz-checksum-xxhash3"
_TWIN = "vault/twin.bin"
_COLD = "vault/cold.bin"
_REQUEST = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _xxhash3_b64(data: bytes) -> str:
    return base64.b64encode(XXHash.compute_xxhash3_64(data)).decode()


def _restore(s3, bucket: str, key: str, digest_of=None) -> int:
    """HTTP status of a Bulk one-day RestoreObject declaring XXHASH3.

    With ``digest_of``, the XXHASH3 header is replaced by ``digest_of(body)`` before signing.
    """
    event = "before-sign.s3.RestoreObject"

    def handler(request, **_):
        body = request.body if isinstance(request.body, bytes) else request.body.encode()
        del request.headers[_HEADER]
        request.headers[_HEADER] = digest_of(body)

    if digest_of is not None:
        s3.meta.events.register(event, handler, unique_id=CHECK)
    try:
        out = s3.restore_object(
            Bucket=bucket, Key=key, RestoreRequest=_REQUEST, ChecksumAlgorithm="XXHASH3"
        )
    finally:
        if digest_of is not None:
            s3.meta.events.unregister(event, unique_id=CHECK)
    return out["ResponseMetadata"]["HTTPStatusCode"]


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject validates an XXHASH3 request digest: a digest of other bytes is BadDigest and
    leaves the GLACIER object with no restore, while the request's own digest starts one (202).

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xxh3rst-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key in (_TWIN, _COLD):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode() * 16, StorageClass="GLACIER")

    status = _restore(s3, bucket, _TWIN, _xxhash3_b64)
    assert status == 202, f"a restore carrying its own XXHASH3 digest returned HTTP {status!r}, not 202"
    twin = s3.head_object(Bucket=bucket, Key=_TWIN).get("Restore")
    assert twin == 'ongoing-request="true"', f"the twin object reports Restore={twin!r} after an accepted restore"

    stale = _xxhash3_b64(b"<RestoreRequest><Days>9</Days></RestoreRequest>")
    got = _refusal(lambda: _restore(s3, bucket, _COLD, lambda _body: stale))
    want = ("BadDigest", "The XXHASH3 you specified did not match the calculated checksum.", 400)
    assert got == want, f"a RestoreObject with a stale XXHASH3 digest answered {got!r}, expected {want!r}"
    cold = s3.head_object(Bucket=bucket, Key=_COLD)
    assert cold.get("StorageClass") == "GLACIER", f"the refused object's class is {cold.get('StorageClass')!r}"
    assert "Restore" not in cold, f"the refused restore left Restore={cold['Restore']!r} on the object"

    status = _restore(s3, bucket, _COLD)
    assert status == 202, f"the same restore with the SDK's XXHASH3 digest returned HTTP {status!r}, not 202"
    cold = s3.head_object(Bucket=bucket, Key=_COLD).get("Restore")
    assert cold == 'ongoing-request="true"', f"after the accepted restore the object reports Restore={cold!r}"
    again = _refusal(lambda: _restore(s3, bucket, _COLD))
    want = ("RestoreAlreadyInProgress", "Object restore is already in progress", 409)
    assert again == want, f"a second restore of the restoring object answered {again!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
