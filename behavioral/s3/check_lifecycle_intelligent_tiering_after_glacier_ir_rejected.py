"""lifecycle-intelligent-tiering-after-glacier-ir-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-intelligent-tiering-after-glacier-ir-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_PREFIX = "instant/"


def _lifecycle(*steps):
    return {
        "Rules": [{
            "ID": "instant-retrieval",
            "Status": "Enabled",
            "Filter": {"Prefix": _PREFIX},
            "Transitions": [{"Days": d, "StorageClass": sc} for d, sc in steps],
        }]
    }


def _read_transitions(s3, bucket):
    """Sorted ``(days, storage_class)`` of the one rule the bucket stores."""
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"stored rules: {rules!r}; expected exactly one"
    return sorted((t["Days"], t["StorageClass"]) for t in rules[0].get("Transitions", []))


def _error_of(fn):
    """``(code, message)`` raised by ``fn``; raises if ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, S3 answered {resp!r}")


def _delete_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GLACIER_IR sits below INTELLIGENT_TIERING in the lifecycle waterfall: the order
    INTELLIGENT_TIERING then GLACIER_IR is stored, the reverse order is refused on PUT.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcit3-")
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    downhill = [(30, "INTELLIGENT_TIERING"), (120, "GLACIER_IR")]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_lifecycle(*downhill))
    stored = _read_transitions(s3, bucket)
    assert stored == downhill, f"INTELLIGENT_TIERING then GLACIER_IR was stored as {stored!r}"

    got = _error_of(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration=_lifecycle((30, "GLACIER_IR"), (120, "INTELLIGENT_TIERING")),
    ))
    want = (
        "InvalidArgument",
        f"'Days' in the 'Transition' action for StorageClass 'GLACIER_IR' for filter "
        f"'(prefix={_PREFIX})' must be greater than 'Days' in the 'Transition' action for "
        f"StorageClass 'INTELLIGENT_TIERING' for filter '(prefix={_PREFIX})'",
    )
    assert got == want, f"GLACIER_IR then INTELLIGENT_TIERING returned {got!r}; wanted {want!r}"

    unchanged = _read_transitions(s3, bucket)
    assert unchanged == downhill, f"a refused PUT left the transitions as {unchanged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
