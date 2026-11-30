"""server-access-log-target-on-directory-bucket-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "server-access-log-target-on-directory-bucket-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_NO_TARGET = "The target bucket for logging does not exist"

# Zone IDs where a Region serves directory buckets (S3 User Guide, Regional and Zonal endpoints).
_ZONES_BY_REGION = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}


def _rejected(call):
    """The refusal ``call`` raises as (code, message); acceptance is a failure of its own."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the request succeeded with {out!r}")


def _remove(s3, bucket):
    def go():
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return go


def _new_general(ctx, s3, prefix):
    bucket = ctx.unique_name(prefix)
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_remove(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _new_directory(ctx, ctl):
    zones = _ZONES_BY_REGION.get(ctx.region)
    assert zones, f"region {ctx.region!r} has no directory-bucket zone in the table"
    base = ctx.unique_name("sim2real-alt-")
    seen = []
    for zone in zones:
        bucket = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(Bucket=bucket, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            })
        except ClientError as exc:
            seen.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_remove(ctl, bucket))
        return bucket
    raise AssertionError(f"every zone refused the directory bucket: {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketLogging naming a directory bucket as the log destination is refused and leaves the
    source bucket's logging off; the same call naming a general purpose bucket takes effect.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    source = _new_general(ctx, s3, "sim2real-alt-src-")
    good_target = _new_general(ctx, s3, "sim2real-alt-dst-")
    dir_target = _new_directory(ctx, ctl)

    before = s3.get_bucket_logging(Bucket=source)
    assert "LoggingEnabled" not in before, f"a new bucket already had logging: {before!r}"

    got = _rejected(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={
        "LoggingEnabled": {"TargetBucket": dir_target, "TargetPrefix": "logs/"},
    }))
    assert got == ("InvalidTargetBucketForLogging", _NO_TARGET), (
        f"a directory bucket as the log destination gave {got!r}"
    )
    after = s3.get_bucket_logging(Bucket=source)
    assert "LoggingEnabled" not in after, f"the refused call still enabled logging: {after!r}"

    # Legal neighbour: the identical request with a general purpose destination.
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={
        "LoggingEnabled": {"TargetBucket": good_target, "TargetPrefix": "logs/"},
    })
    enabled = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled") or {}
    assert (enabled.get("TargetBucket"), enabled.get("TargetPrefix")) == (good_target, "logs/"), (
        f"logging to a general purpose bucket read back as {enabled!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
