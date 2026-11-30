"""lifecycle-noncurrent-intelligent-tiering-after-one-zone-ia-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-noncurrent-intelligent-tiering-after-one-zone-ia-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_PREFIX = "history/"


def _noncurrent(*steps):
    """One enabled rule moving noncurrent versions through ``(noncurrent_days, class)`` steps."""
    return {
        "Rules": [{
            "ID": "old-versions",
            "Status": "Enabled",
            "Filter": {"Prefix": _PREFIX},
            "NoncurrentVersionTransitions": [
                {"NoncurrentDays": d, "StorageClass": sc} for d, sc in steps
            ],
        }]
    }


def _steps(s3, bucket):
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"expected the one rule written, read {rules!r}"
    return sorted(
        (t["NoncurrentDays"], t["StorageClass"])
        for t in rules[0].get("NoncurrentVersionTransitions", [])
    )


def _rejection(fn):
    """``(code, message)`` from the refused call; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the noncurrent rule was accepted: {out!r}")


def _cleanup_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Noncurrent-version transitions follow the same waterfall as current ones: STANDARD_IA
    then INTELLIGENT_TIERING is stored, ONEZONE_IA then INTELLIGENT_TIERING is refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcit4-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _cleanup_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    accepted = [(30, "STANDARD_IA"), (60, "INTELLIGENT_TIERING")]
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_noncurrent(*accepted)
    )
    read = _steps(s3, bucket)
    assert read == accepted, f"noncurrent STANDARD_IA then INTELLIGENT_TIERING read as {read!r}"

    got = _rejection(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration=_noncurrent((30, "ONEZONE_IA"), (60, "INTELLIGENT_TIERING")),
    ))
    want = (
        "InvalidArgument",
        f"'NoncurrentDays' in the 'NoncurrentVersionTransition' action for StorageClass "
        f"'ONEZONE_IA' for filter '(prefix={_PREFIX})' must be greater than 'NoncurrentDays' in "
        f"the 'NoncurrentVersionTransition' action for StorageClass 'INTELLIGENT_TIERING' for "
        f"filter '(prefix={_PREFIX})'",
    )
    assert got == want, f"noncurrent ONEZONE_IA then INTELLIGENT_TIERING gave {got!r}, not {want!r}"

    remaining = _steps(s3, bucket)
    assert remaining == accepted, f"the refusal altered the noncurrent transitions: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
