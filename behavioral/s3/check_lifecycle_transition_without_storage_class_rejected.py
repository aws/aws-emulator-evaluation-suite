"""lifecycle-transition-without-storage-class-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lifecycle-transition-without-storage-class-rejected'
GROUP = 'lifecycle'
SERVICES = ['s3']

_SCHEMA_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refused(fn):
    """The (code, message) pair ``fn`` is refused with; raises when ``fn`` is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the put was accepted: {accepted!r}")


def _on_missing_ok(undo, *gone_codes):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _stored(ctx, s3, bucket, expected):
    """Read the lifecycle rules until they equal ``expected``, within a bounded window."""
    stop = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 30))
    while True:
        try:
            got = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            got = exc.response["Error"]["Code"]
        if got == expected:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"stored lifecycle rules stayed {got!r}, expected {expected!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Transition or NoncurrentVersionTransition with no StorageClass is refused and changes no
    stored rule, while a rule with no transition needs no StorageClass at all.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Transition.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcclass-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_on_missing_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def rule(rule_id, **actions):
        return {"ID": rule_id, "Status": "Enabled", "Filter": {"Prefix": "cold/"}, **actions}

    def put(*rules):
        return s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": list(rules)}
        )

    expiry_only = rule("expire-only", Expiration={"Days": 400})
    put(expiry_only)
    _stored(ctx, s3, bucket, [expiry_only])

    got = _refused(lambda: put(rule("no-class", Transitions=[{"Days": 30}])))
    assert got == _SCHEMA_REFUSAL, f"a Transition with Days and no StorageClass gave {got!r}"
    _stored(ctx, s3, bucket, [expiry_only])

    got = _refused(lambda: put(
        rule("no-class-noncurrent", NoncurrentVersionTransitions=[{"NoncurrentDays": 30}])))
    assert got == _SCHEMA_REFUSAL, (
        f"a NoncurrentVersionTransition with NoncurrentDays and no StorageClass gave {got!r}"
    )
    _stored(ctx, s3, bucket, [expiry_only])

    classed = rule(
        "with-class",
        Transitions=[{"Days": 30, "StorageClass": "STANDARD_IA"}],
        NoncurrentVersionTransitions=[{"NoncurrentDays": 30, "StorageClass": "STANDARD_IA"}],
    )
    put(classed)
    _stored(ctx, s3, bucket, [classed])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
