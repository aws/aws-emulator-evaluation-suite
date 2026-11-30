"""sseinv-get-bucket-encryption-on-a-missing-bucket-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sseinv-get-bucket-encryption-on-a-missing-bucket-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

_MISSING = "The specified bucket does not exist"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketEncryption on a bucket just deleted is NoSuchBucket naming it, never the AES256
    default rule it answered with moments before the delete.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-sseinv-nx-")

    rule = _default_rule(s3, bucket)  # positive control
    assert rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256", f"{rule!r}"

    s3.delete_bucket(Bucket=bucket)

    got = _refused_eventually(
        lambda: s3.get_bucket_encryption(Bucket=bucket), "GetBucketEncryption on the deleted bucket"
    )
    assert got == ("NoSuchBucket", _MISSING, bucket), (
        f"GetBucketEncryption on the deleted bucket must be NoSuchBucket with {_MISSING!r} naming "
        f"the bucket, not the AES256 default it answered with before the delete; got {got!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A fresh, empty bucket under ctx.unique_name; its teardown tolerates an already-deleted bucket."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


def _refused_eventually(fn, what: str, *, budget_s: float = 60.0) -> tuple:
    """(Code, Message, BucketName) once fn() is refused; a bucket delete may reach a read late."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message"), err.get("BucketName")
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still answered {budget_s}s after the delete: {result!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
