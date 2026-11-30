"""lifecycle-noncurrent-transition-keeping-101-newer-versions-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-noncurrent-transition-keeping-101-newer-versions-rejected"
GROUP = "lifecycle-limits"
SERVICES = ["s3"]

_ACTION = "NoncurrentVersionTransition"
_EXPECTED = (
    "InvalidArgument",
    f"'NewerNoncurrentVersions' for {_ACTION} action must be a positive integer and not exceed 100",
)


def _refused_with(call):
    """Code and message of the error call() raises; raises itself if call() is accepted."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _quietly_absent(call, *absent_codes):
    def run_delete():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return run_delete


def _lifecycle(retain: int) -> dict:
    return {
        "Rules": [{
            "ID": "tier-noncurrent",
            "Filter": {"Prefix": "reports/"},
            "Status": "Enabled",
            "NoncurrentVersionTransitions": [{
                "NoncurrentDays": 30,
                "StorageClass": "STANDARD_IA",
                "NewerNoncurrentVersions": retain,
            }],
        }]
    }


def _retained(s3, bucket: str):
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"one rule was stored, GetBucketLifecycleConfiguration gave {rules!r}"
    moves = rules[0]["NoncurrentVersionTransitions"]
    assert len(moves) == 1, f"one noncurrent transition was stored, read back {moves!r}"
    return moves[0].get("NewerNoncurrentVersions")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A noncurrent-version transition may hold back at most 100 newer versions: 100 is stored,
    101 is refused with its exact message and the stored transition is unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-nncv-tr-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_quietly_absent(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_lifecycle(100))
    retained = _retained(s3, bucket)
    assert retained == 100, f"the stored transition keeps {retained!r} newer versions, expected 100"

    got = _refused_with(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_lifecycle(101)))
    assert got == _EXPECTED, f"a transition keeping 101 newer versions answered {got!r}, wanted {_EXPECTED!r}"

    retained = _retained(s3, bucket)
    assert retained == 100, f"the refused put left the transition keeping {retained!r}, not 100"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
