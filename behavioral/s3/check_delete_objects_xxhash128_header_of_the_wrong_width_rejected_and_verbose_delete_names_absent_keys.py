"""delete-objects-xxhash128-header-of-the-wrong-width-rejected-and-verbose-delete-names-absent-keys."""

from __future__ import annotations

import base64

from awscrt.checksums import XXHash
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-xxhash128-header-of-the-wrong-width-rejected-and-verbose-delete-names-absent-keys"
GROUP = "data_integrity"
SERVICES = ["s3"]

_STORED = ("inbox/msg-a.eml", "inbox/msg-b.eml")
_NEVER_WRITTEN = "inbox/msg-z.eml"
_HEADER = "x-amz-checksum-xxhash128"


def _digest_b64(data: bytes, *, wide: bool) -> str:
    """Base64 XXH3 digest of ``data``: 128-bit when ``wide``, else 64-bit."""
    h = XXHash.new_xxhash3_128() if wide else XXHash.new_xxhash3_64()
    h.update(data)
    return base64.b64encode(h.finalize()).decode()


def _cleanup_call(undo, *already_gone: str):
    """Teardown wrapper that re-raises every error but the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return call


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[int, str, str]:
    """``(status, code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"the call should have been refused but answered {out!r}")


def _listed(s3, bucket: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="inbox/")
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DeleteObjects XXHASH128 header holding a 64-bit digest is refused and deletes nothing; with the
    body's 128-bit XXH3 a verbose delete reports every listed key, the never-written one included.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dx128-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_cleanup_call(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in _STORED:
        s3.put_object(Bucket=bucket, Key=key, Body=f"Subject: {key}\n\nbody\n".encode())
    assert _listed(s3, bucket) == sorted(_STORED), f"before deleting the bucket listed {_listed(s3, bucket)!r}"

    targets = [*_STORED, _NEVER_WRITTEN]
    batch = {"Objects": [{"Key": k} for k in targets], "Quiet": False}

    def narrow(request, **_kw) -> None:
        # A correct XXH3 of the body, but the 64-bit form where the header names the 128-bit one.
        request.headers.replace_header(_HEADER, _digest_b64(bytes(request.body), wide=False))

    s3.meta.events.register("before-sign.s3.DeleteObjects", narrow, unique_id=f"{CHECK}-narrow")
    try:
        got = _refusal(lambda: s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH128"))
    finally:
        s3.meta.events.unregister("before-sign.s3.DeleteObjects", unique_id=f"{CHECK}-narrow")
    want = (400, "InvalidRequest", "Value for x-amz-checksum-xxhash128 header is invalid.")
    assert got == want, f"a 64-bit digest under the XXHASH128 header was answered {got!r}, expected {want!r}"
    assert _listed(s3, bucket) == sorted(_STORED), (
        f"after the refusal the bucket listed {_listed(s3, bucket)!r}, expected {sorted(_STORED)!r}"
    )

    sent: dict = {}

    def capture(request, **_kw) -> None:
        sent["digest"] = request.headers.get(_HEADER)
        sent["body"] = bytes(request.body)

    s3.meta.events.register("before-send.s3.DeleteObjects", capture, unique_id=f"{CHECK}-cap")
    try:
        done = s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="XXHASH128")
    finally:
        s3.meta.events.unregister("before-send.s3.DeleteObjects", unique_id=f"{CHECK}-cap")
    digest = sent["digest"].decode() if isinstance(sent["digest"], bytes) else sent["digest"]
    assert digest == _digest_b64(sent["body"], wide=True), (
        f"the accepted request carried XXHASH128 {digest!r}, not the 128-bit digest of its body"
    )
    reported = sorted(d["Key"] for d in done.get("Deleted", []))
    assert reported == sorted(targets), f"verbose DeleteObjects reported Deleted {reported!r}, expected {sorted(targets)!r}"
    assert "Errors" not in done, f"verbose DeleteObjects reported Errors {done['Errors']!r}"

    assert _listed(s3, bucket) == [], f"after the accepted delete the bucket listed {_listed(s3, bucket)!r}"
    for key in targets:
        gone = _refusal(lambda k=key: s3.get_object(Bucket=bucket, Key=k))
        assert gone == (404, "NoSuchKey", "The specified key does not exist."), f"GetObject on {key!r} after the delete answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
