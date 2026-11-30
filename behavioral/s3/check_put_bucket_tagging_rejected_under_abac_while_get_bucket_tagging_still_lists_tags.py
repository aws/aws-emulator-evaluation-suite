"""put-bucket-tagging-rejected-under-abac-while-get-bucket-tagging-still-lists-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-tagging-rejected-under-abac-while-get-bucket-tagging-still-lists-tags"
GROUP = "tagging"
SERVICES = ["s3"]


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _tag_map(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


def _await(read, want, what: str, ctx):
    """Poll ``read()`` until it equals ``want``, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 30.0))
    got = read()
    while got != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.0)
        got = read()
    return got


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With ABAC enabled a bucket refuses PutBucketTagging yet GetBucketTagging keeps listing the
    tags set before; disabling ABAC makes the identical PutBucketTagging succeed again.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/buckets-tagging-enable-abac.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-abac-tags-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    before = {"sim2real": CHECK, "team": "ledger"}
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in before.items()]}
    )
    _await(lambda: _tag_map(s3, bucket), before, "tags written before ABAC", ctx)

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    _await(
        lambda: s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"],
        "Enabled", "ABAC status after enabling it", ctx,
    )

    listed = _tag_map(s3, bucket)
    assert listed == before, f"GetBucketTagging under ABAC listed {listed!r}, expected {before!r}"

    after = {"sim2real": CHECK, "team": "payroll"}
    new_tagging = {"TagSet": [{"Key": k, "Value": v} for k, v in after.items()]}
    got = _refusal(lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging=new_tagging))
    assert got == (
        "BadRequest",
        "This S3 general purpose bucket has attribute-based access control (ABAC) enabled. To add "
        "tags to this bucket, initiate a TagResource request. To delete tags from this bucket, "
        "initiate an UntagResource request.",
    ), (
        f"PutBucketTagging on an ABAC-enabled bucket answered {got!r}"
    )
    unchanged = _tag_map(s3, bucket)
    assert unchanged == before, (
        f"a refused PutBucketTagging still changed the tags to {unchanged!r}; expected {before!r}"
    )

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Disabled"})
    _await(
        lambda: s3.get_bucket_abac(Bucket=bucket)["AbacStatus"]["Status"],
        "Disabled", "ABAC status after disabling it", ctx,
    )
    s3.put_bucket_tagging(Bucket=bucket, Tagging=new_tagging)
    _await(lambda: _tag_map(s3, bucket), after, "tags written once ABAC is disabled", ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
