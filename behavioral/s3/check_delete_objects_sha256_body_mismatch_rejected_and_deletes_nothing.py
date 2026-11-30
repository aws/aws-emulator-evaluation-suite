"""delete-objects-sha256-body-mismatch-rejected-and-deletes-nothing."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-objects-sha256-body-mismatch-rejected-and-deletes-nothing'
GROUP = 'checksums'
SERVICES = ['s3']

_HEADER = "x-amz-checksum-sha256"
# A well-formed SHA-256 that belongs to other bytes than any request body this check sends.
_FOREIGN_DIGEST = base64.b64encode(hashlib.sha256(b"not the multi-object delete body").digest()).decode()


def _raise_unless_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(call):
    """(status, code, message) of the refused call; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"DeleteObjects with a mismatched body SHA256 was accepted: {answer!r}")


def _keys_present(s3, bucket: str) -> set:
    found = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        found.update(obj["Key"] for obj in page.get("Contents", []))
    return found


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteObjects whose x-amz-checksum-sha256 does not match its XML body is refused with
    BadDigest and deletes no key; the same request with the true body SHA256 deletes them all.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-delsha-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_raise_unless_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    keys = ["batch/alpha.txt", "batch/bravo.txt", "batch/charlie.txt", "probe/warmup.txt"]
    for key in keys:
        s3.put_object(Bucket=bucket, Key=key, Body=f"contents of {key}".encode())
        ctx.on_cleanup(_raise_unless_missing(
            lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))

    # Positive control: the SDK's own body SHA256 is accepted and the key goes away.
    warm = s3.delete_objects(
        Bucket=bucket, ChecksumAlgorithm="SHA256",
        Delete={"Objects": [{"Key": "probe/warmup.txt"}]},
    )
    assert [d["Key"] for d in warm.get("Deleted", [])] == ["probe/warmup.txt"], (
        f"the control DeleteObjects reported Deleted {warm.get('Deleted')!r}, Errors {warm.get('Errors')!r}"
    )
    assert "probe/warmup.txt" not in _keys_present(s3, bucket), "the control delete left its key behind"

    batch = {"Objects": [{"Key": k} for k in keys[:3]]}
    swapped = []

    def _swap_digest(request, **_):
        sent = request.headers.get(_HEADER)
        swapped.append(sent)
        if sent is not None:
            del request.headers[_HEADER]
            request.headers[_HEADER] = _FOREIGN_DIGEST

    event = "before-sign.s3.DeleteObjects"
    s3.meta.events.register(event, _swap_digest)
    try:
        status, code, message = _refusal(
            lambda: s3.delete_objects(Bucket=bucket, ChecksumAlgorithm="SHA256", Delete=batch)
        )
    finally:
        s3.meta.events.unregister(event, _swap_digest)
    assert swapped and swapped[-1] not in (None, _FOREIGN_DIGEST), (
        f"the request carried no SDK-computed {_HEADER} to replace: {swapped!r}"
    )
    assert (status, code, message) == (
        400, "BadDigest", "The SHA256 you specified did not match the calculated checksum."
    ), f"a mismatched body SHA256 was answered {(status, code, message)!r}"

    survivors = _keys_present(s3, bucket)
    assert survivors == set(keys[:3]), (
        f"after the refused delete the bucket holds {sorted(survivors)!r}, expected {sorted(keys[:3])!r}"
    )

    done = s3.delete_objects(Bucket=bucket, ChecksumAlgorithm="SHA256", Delete=batch)
    deleted = sorted(d["Key"] for d in done.get("Deleted", []))
    assert deleted == sorted(keys[:3]) and not done.get("Errors"), (
        f"the corrected DeleteObjects reported Deleted {deleted!r}, Errors {done.get('Errors')!r}"
    )
    remaining = _keys_present(s3, bucket)
    assert remaining == set(), f"after the corrected delete the bucket still lists {sorted(remaining)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
