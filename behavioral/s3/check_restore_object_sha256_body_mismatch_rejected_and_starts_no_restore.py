"""restore-object-sha256-body-mismatch-rejected-and-starts-no-restore."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'restore-object-sha256-body-mismatch-rejected-and-starts-no-restore'
GROUP = 'checksums'
SERVICES = ['s3']

_SHA256_HEADER = "x-amz-checksum-sha256"
_WRONG = base64.b64encode(hashlib.sha256(b"some other restore request").digest()).decode()
# Bulk keeps the restore ongoing for hours, so no copy becomes available within the check.
_RESTORE = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}


def _unless_gone(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refused(call):
    """(status, code, message) of the refusal; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"RestoreObject with a mismatched body SHA256 was accepted: {answer!r}")


def _archived(ctx, s3, bucket: str, key: str) -> None:
    s3.put_object(Bucket=bucket, Key=key, Body=f"archived {key}".encode(), StorageClass="GLACIER")
    ctx.on_cleanup(_unless_gone(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RestoreObject whose x-amz-checksum-sha256 does not match its XML body is refused with
    BadDigest and leaves the GLACIER object unrestored; the true body SHA256 starts the restore.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rstsha-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_unless_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    control, target = "vault/control.txt", "vault/target.txt"
    _archived(ctx, s3, bucket, control)
    _archived(ctx, s3, bucket, target)

    started = s3.restore_object(
        Bucket=bucket, Key=control, ChecksumAlgorithm="SHA256", RestoreRequest=_RESTORE
    )
    assert started["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the control restore answered {started['ResponseMetadata']['HTTPStatusCode']!r}, expected 202"
    )

    replaced = []

    def _corrupt(request, **_):
        original = request.headers.get(_SHA256_HEADER)
        replaced.append(original)
        if original is not None:
            del request.headers[_SHA256_HEADER]
            request.headers[_SHA256_HEADER] = _WRONG

    hook = "before-sign.s3.RestoreObject"
    s3.meta.events.register(hook, _corrupt)
    try:
        status, code, message = _refused(lambda: s3.restore_object(
            Bucket=bucket, Key=target, ChecksumAlgorithm="SHA256", RestoreRequest=_RESTORE
        ))
    finally:
        s3.meta.events.unregister(hook, _corrupt)
    assert replaced and replaced[-1] not in (None, _WRONG), (
        f"the request carried no SDK-computed {_SHA256_HEADER} to replace: {replaced!r}"
    )
    assert (status, code, message) == (
        400, "BadDigest", "The SHA256 you specified did not match the calculated checksum."
    ), f"a mismatched RestoreObject body SHA256 was answered {(status, code, message)!r}"

    untouched = s3.head_object(Bucket=bucket, Key=target)
    assert "Restore" not in untouched, (
        f"the refused restore still left x-amz-restore {untouched.get('Restore')!r} on the object"
    )
    assert untouched.get("StorageClass") == "GLACIER", (
        f"the target's StorageClass is {untouched.get('StorageClass')!r}, expected 'GLACIER'"
    )

    retried = s3.restore_object(
        Bucket=bucket, Key=target, ChecksumAlgorithm="SHA256", RestoreRequest=_RESTORE
    )
    assert retried["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the corrected restore answered {retried['ResponseMetadata']['HTTPStatusCode']!r}, expected 202"
    )
    for key in (control, target):
        restore = s3.head_object(Bucket=bucket, Key=key).get("Restore")
        assert restore == 'ongoing-request="true"', (
            f"{key} reports x-amz-restore {restore!r} after an accepted Bulk restore, "
            "expected an ongoing restore"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
