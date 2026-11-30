"""delete-objects-with-a-wrong-sha512-request-checksum-rejected."""

from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-objects-with-a-wrong-sha512-request-checksum-rejected"
GROUP = "data_integrity"
SERVICES = ["s3"]

_KEYS = ["queue/a.json", "queue/b.json", "queue/c.json"]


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


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _keys(s3, bucket: str) -> list[str]:
    return sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    )


def _forge_sha512(**kwargs) -> None:
    """Sets an x-amz-checksum-sha512 that is the digest of other bytes, so the SDK sends it as is."""
    other = base64.b64encode(hashlib.sha512(b"some other request body").digest()).decode()
    kwargs["params"]["headers"]["x-amz-checksum-sha512"] = other


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObjects whose x-amz-checksum-sha512 is not the digest of its body is refused BadDigest
    and deletes nothing; the same request with its true SHA512 deletes every listed key.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-delsha512-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=f'{{"job": "{key}"}}'.encode())
    assert _keys(s3, bucket) == _KEYS, f"before any delete the bucket held {_keys(s3, bucket)!r}"

    batch = {"Objects": [{"Key": k} for k in _KEYS[:2]], "Quiet": False}

    # The forged header applies to this one request only; the hook is removed before the retry.
    s3.meta.events.register("before-call.s3.DeleteObjects", _forge_sha512, unique_id=CHECK)
    try:
        got = _refusal(
            lambda: s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="SHA512")
        )
    finally:
        s3.meta.events.unregister("before-call.s3.DeleteObjects", unique_id=CHECK)
    message = "The SHA512 you specified did not match the calculated checksum."
    want = ("BadDigest", message)
    assert got == want, (
        f"DeleteObjects with a mismatched SHA512 was answered {got!r}, expected {want!r}"
    )
    assert _keys(s3, bucket) == _KEYS, (
        f"after the refused DeleteObjects the bucket held {_keys(s3, bucket)!r}, expected {_KEYS!r}"
    )

    done = s3.delete_objects(Bucket=bucket, Delete=batch, ChecksumAlgorithm="SHA512")
    deleted = sorted(d["Key"] for d in done.get("Deleted", []))
    assert deleted == _KEYS[:2], f"DeleteObjects reported Deleted {deleted!r}, expected {_KEYS[:2]!r}"
    assert done.get("Errors", []) == [], f"DeleteObjects reported Errors {done.get('Errors')!r}"
    assert _keys(s3, bucket) == _KEYS[2:], (
        f"after DeleteObjects the bucket held {_keys(s3, bucket)!r}, expected {_KEYS[2:]!r}"
    )
    gone = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_KEYS[0]))
    assert gone == ("404", "Not Found"), f"HeadObject on a deleted key answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
