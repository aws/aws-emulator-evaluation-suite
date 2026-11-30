"""lifecycle-intelligent-tiering-after-one-zone-ia-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-intelligent-tiering-after-one-zone-ia-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_PREFIX = "archive/"


def _rule(*steps):
    """One enabled prefix rule whose transitions are ``(days, storage_class)`` pairs."""
    return {
        "Rules": [{
            "ID": "waterfall",
            "Status": "Enabled",
            "Filter": {"Prefix": _PREFIX},
            "Transitions": [{"Days": d, "StorageClass": sc} for d, sc in steps],
        }]
    }


def _stored(s3, bucket):
    """The bucket's transitions as sorted ``(days, storage_class)`` pairs."""
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"expected one stored rule, got {rules!r}"
    return sorted((t["Days"], t["StorageClass"]) for t in rules[0].get("Transitions", []))


def _refusal(fn):
    """``(code, message)`` of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the configuration was accepted, answer {result!r}")


def _drop_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule may move objects into INTELLIGENT_TIERING from STANDARD_IA but not from
    ONEZONE_IA: the waterfall order is enforced on PUT and a refused rule leaves the stored one.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcit1-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    allowed = [(30, "STANDARD_IA"), (60, "INTELLIGENT_TIERING")]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_rule(*allowed))
    assert _stored(s3, bucket) == allowed, (
        f"STANDARD_IA then INTELLIGENT_TIERING read back as {_stored(s3, bucket)!r}"
    )

    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration=_rule((30, "ONEZONE_IA"), (60, "INTELLIGENT_TIERING")),
    ))
    want = (
        "InvalidArgument",
        f"'Days' in the 'Transition' action for StorageClass 'ONEZONE_IA' for filter "
        f"'(prefix={_PREFIX})' must be greater than 'Days' in the 'Transition' action for "
        f"StorageClass 'INTELLIGENT_TIERING' for filter '(prefix={_PREFIX})'",
    )
    assert got == want, f"ONEZONE_IA then INTELLIGENT_TIERING answered {got!r}, expected {want!r}"

    after = _stored(s3, bucket)
    assert after == allowed, f"the refused rule changed the stored transitions to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
