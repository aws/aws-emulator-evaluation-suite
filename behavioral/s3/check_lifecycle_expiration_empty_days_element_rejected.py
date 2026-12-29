"""lifecycle-expiration-empty-days-element-rejected."""
from __future__ import annotations

import base64
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-empty-days-element-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_DAYS = 30
_WITH_DAYS = f"<Expiration><Days>{_DAYS}</Days></Expiration>".encode()
_WITHOUT_DAYS = b"<Expiration><Days></Days></Expiration>"
_REFUSAL = ("InvalidArgument", "'Days' for Expiration action must be a positive integer")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """The ``(code, message)`` that refuses ``fn``; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted but should be refused: {accepted!r}")


def _put_blank_days(s3, bucket: str, lifecycle: dict):
    """PutBucketLifecycleConfiguration with the Expiration Days element sent empty.

    Days serialises only as an integer, so it is emptied before signing and the body checksum
    header the SDK computed is recomputed over the edited body.
    """

    def blank_days(request, **_):
        body = request.data if isinstance(request.data, bytes) else request.data.encode()
        assert body.count(_WITH_DAYS) == 1, f"the serialised body has no single {_WITH_DAYS!r}"
        body = body.replace(_WITH_DAYS, _WITHOUT_DAYS)
        sums = [h for h in request.headers if h.lower().startswith("x-amz-checksum-")]
        assert [h.lower() for h in sums] == ["x-amz-checksum-crc32"], (
            f"the SDK sent body checksum headers {sums!r}, expected only CRC32"
        )
        del request.headers[sums[0]]
        request.headers["x-amz-checksum-crc32"] = base64.b64encode(
            zlib.crc32(body).to_bytes(4, "big")).decode()
        request.headers["Content-Length"] = str(len(body))
        request.data = body

    event = "before-sign.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register(event, blank_days)
    try:
        return s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration=lifecycle)
    finally:
        s3.meta.events.unregister(event, blank_days)


def _rules_once_visible(ctx, s3, bucket: str, rule_id: str) -> list:
    """The bucket's lifecycle rules, read until the rule ``rule_id`` is visible."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            rules = []
        if [r["ID"] for r in rules] == [rule_id]:
            return rules
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted lifecycle rule never read back; last read {rules!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutBucketLifecycleConfiguration refuses an Expiration whose Days element is empty, storing no
    configuration on a fresh bucket and keeping a stored rule; the same rule with Days is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleExpiration.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lced-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    lifecycle = {"Rules": [{
        "ID": "expire-scratch", "Status": "Enabled", "Filter": {"Prefix": "scratch/"},
        "Expiration": {"Days": _DAYS},
    }]}

    got = _denial(lambda: _put_blank_days(s3, bucket, lifecycle))
    assert got == _REFUSAL, f"an Expiration with an empty Days element answered {got!r}"
    none_stored = _denial(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert none_stored == (
        "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"
    ), f"after the refused put the lifecycle read answered {none_stored!r}"

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=lifecycle)
    stored = _rules_once_visible(ctx, s3, bucket, "expire-scratch")
    assert stored[0].get("Expiration") == {"Days": _DAYS}, (
        f"the accepted rule reads back with Expiration {stored[0].get('Expiration')!r}"
    )

    got = _denial(lambda: _put_blank_days(s3, bucket, lifecycle))
    assert got == _REFUSAL, f"an empty Days element over a stored rule answered {got!r}"
    kept = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert kept == stored, f"the refused put changed the stored rules from {stored!r} to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
