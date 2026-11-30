"""lifecycle-noncurrent-expiration-keeping-101-newer-versions-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-noncurrent-expiration-keeping-101-newer-versions-rejected"
GROUP = "lifecycle-limits"
SERVICES = ["s3"]

_EXPECTED = (
    "InvalidArgument",
    "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be a positive integer"
    " and not exceed 100",
)


def _refusal(fn):
    """The (code, message) pair fn() is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(fn, *codes):
    """Run a delete, treating only the given not-found codes as already deleted."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _config(keep: int) -> dict:
    return {
        "Rules": [{
            "ID": "trim-old-versions",
            "Filter": {"Prefix": "archive/"},
            "Status": "Enabled",
            "NoncurrentVersionExpiration": {"NoncurrentDays": 1, "NewerNoncurrentVersions": keep},
        }]
    }


def _kept(s3, bucket: str):
    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"expected one lifecycle rule, read back {rules!r}"
    return rules[0]["NoncurrentVersionExpiration"].get("NewerNoncurrentVersions")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A noncurrent-version expiration may retain at most 100 newer versions: 100 is stored,
    101 is refused with its exact message and leaves the stored rule as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-nncv-exp-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_config(100))
    kept = _kept(s3, bucket)
    assert kept == 100, f"the accepted rule reads back NewerNoncurrentVersions={kept!r}, expected 100"

    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_config(101)))
    assert got == _EXPECTED, f"retaining 101 newer versions answered {got!r}, expected {_EXPECTED!r}"

    kept = _kept(s3, bucket)
    assert kept == 100, f"after the refused put the rule reads NewerNoncurrentVersions={kept!r}, not 100"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
