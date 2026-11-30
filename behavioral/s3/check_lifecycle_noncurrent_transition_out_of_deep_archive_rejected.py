"""lifecycle-noncurrent-transition-out-of-deep-archive-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-noncurrent-transition-out-of-deep-archive-rejected"
GROUP = "lifecycle-transitions"
SERVICES = ["s3"]


def _noncurrent(rule_id: str, steps: list) -> dict:
    return {
        "ID": rule_id,
        "Status": "Enabled",
        "Filter": {"Prefix": "older/"},
        "NoncurrentVersionTransitions": [
            {"NoncurrentDays": days, "StorageClass": cls} for days, cls in steps
        ],
    }


_LEGAL = _noncurrent("ir-then-deep", [(30, "GLACIER_IR"), (150, "DEEP_ARCHIVE")])
_ILLEGAL = _noncurrent("deep-then-ir", [(30, "DEEP_ARCHIVE"), (150, "GLACIER_IR")])


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of a refused call; a call that succeeds fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"S3 accepted a configuration it must refuse; response {resp!r}")


def _versioned_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-lcnc-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _delete_bucket(s3, bucket: str) -> None:
    """Remove the bucket, which the check writes no objects to; NoSuchBucket means it is gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _steps(rules) -> list:
    return [
        (r["ID"], [(t["NoncurrentDays"], t["StorageClass"])
                   for t in sorted(r["NoncurrentVersionTransitions"], key=lambda t: t["NoncurrentDays"])])
        for r in sorted(rules, key=lambda r: r["ID"])
    ]


def _settle(ctx, s3, bucket: str, want: list) -> list:
    """Read the stored rules until they equal `want` or the check's time runs short."""
    left = ctx.time_left()
    stop = time.monotonic() + max(20.0, 120.0 if left is None else left - 60.0)
    while True:
        try:
            got = _steps(s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            got = None
        if got == want or time.monotonic() >= stop:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Noncurrent-version transitions cannot leave DEEP_ARCHIVE: GLACIER_IR then DEEP_ARCHIVE is
    stored, DEEP_ARCHIVE then GLACIER_IR is refused with InvalidArgument and the stored rule stays.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = _versioned_bucket(ctx, s3)

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_LEGAL]})
    want = _steps([_LEGAL])
    got = _settle(ctx, s3, bucket, want)
    assert got == want, f"the GLACIER_IR -> DEEP_ARCHIVE noncurrent rule read back as {got!r}"

    answer = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_ILLEGAL]}))
    expected = (
        "'NoncurrentDays' in the 'NoncurrentVersionTransition' action for StorageClass 'DEEP_ARCHIVE'"
        " for filter '(prefix=older/)' must be greater than 'NoncurrentDays' in the"
        " 'NoncurrentVersionTransition' action for StorageClass 'GLACIER_IR' for filter '(prefix=older/)'"
    )
    assert answer == ("InvalidArgument", expected), (
        f"noncurrent DEEP_ARCHIVE@30 -> GLACIER_IR@150 answered {answer!r}"
    )

    kept = _steps(s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"])
    assert kept == want, f"the refused configuration replaced the stored rules with {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
