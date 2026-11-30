"""lifecycle-standard-ia-after-intelligent-tiering-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-standard-ia-after-intelligent-tiering-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_PREFIX = "tiered/"


def _config(*steps):
    """A single enabled rule on ``_PREFIX`` with the given ``(days, storage_class)`` transitions."""
    return {
        "Rules": [{
            "ID": "it-exit",
            "Status": "Enabled",
            "Filter": {"Prefix": _PREFIX},
            "Transitions": [{"Days": d, "StorageClass": sc} for d, sc in steps],
        }]
    }


def _transitions(s3, bucket):
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"the bucket holds {len(rules)} rules, expected 1: {rules!r}"
    return sorted((t["Days"], t["StorageClass"]) for t in rules[0].get("Transitions", []))


def _refused(fn):
    """The ``(code, message)`` pair a refused call carries; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"S3 accepted the configuration: {answer!r}")


def _remove_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Objects leave INTELLIGENT_TIERING by lifecycle only to colder classes: ONEZONE_IA is
    accepted after it, STANDARD_IA is refused on PUT and the stored rule is kept.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcit2-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    legal = [(30, "INTELLIGENT_TIERING"), (60, "ONEZONE_IA")]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_config(*legal))
    first = _transitions(s3, bucket)
    assert first == legal, f"INTELLIGENT_TIERING then ONEZONE_IA was stored as {first!r}"

    got = _refused(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration=_config((30, "INTELLIGENT_TIERING"), (60, "STANDARD_IA")),
    ))
    expected = (
        "InvalidArgument",
        f"'Days' in the 'Transition' action for StorageClass 'INTELLIGENT_TIERING' for filter "
        f"'(prefix={_PREFIX})' must be greater than 'Days' in the 'Transition' action for "
        f"StorageClass 'STANDARD_IA' for filter '(prefix={_PREFIX})'",
    )
    assert got == expected, f"INTELLIGENT_TIERING then STANDARD_IA gave {got!r}, not {expected!r}"

    kept = _transitions(s3, bucket)
    assert kept == legal, f"after the refusal the bucket's transitions are {kept!r}, not {legal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
