"""directory-bucket-logging-calls-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-logging-calls-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_NOT_ALLOWED = "The specified method is not allowed against this resource."
_NOT_IMPLEMENTED = "The information you provided implies functionality that is not implemented."

# Availability Zone IDs that host directory buckets, per Region (S3 User Guide, endpoints table).
_EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _drop_bucket(s3, bucket):
    def undo():
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return undo


def _directory_bucket(ctx, ctl):
    """Create a directory bucket in the first zone of the Region that takes one."""
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no directory-bucket zone IDs listed for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dlg-")
    refusals = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            ctl.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            )
        except ClientError as exc:
            refusals.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_drop_bucket(ctl, name))
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {refusals!r}")


def _general_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket refuses GetBucketLogging and PutBucketLogging, since server access
    logs exist only for general purpose buckets; a general purpose bucket takes the same calls.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLogging.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    target = _general_bucket(ctx, s3, "sim2real-dlg-t-")
    source = _general_bucket(ctx, s3, "sim2real-dlg-s-")
    directory = _directory_bucket(ctx, ctl)

    # Positive control: logging configured on a general purpose bucket reads back.
    s3.put_bucket_logging(
        Bucket=source,
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": target, "TargetPrefix": "gp/"}},
    )
    read = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled") or {}
    assert (read.get("TargetBucket"), read.get("TargetPrefix")) == (target, "gp/"), (
        f"the general purpose bucket's logging read back as {read!r}"
    )

    read_code, read_message = _refusal(lambda: ctl.get_bucket_logging(Bucket=directory))
    assert read_code == "MethodNotAllowed", f"GetBucketLogging gave code {read_code!r}"
    assert read_message == _NOT_ALLOWED, f"GetBucketLogging gave message {read_message!r}"

    write_code, write_message = _refusal(lambda: ctl.put_bucket_logging(
        Bucket=directory,
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": target, "TargetPrefix": "dir/"}},
    ))
    assert write_code == "NotImplemented", f"PutBucketLogging gave code {write_code!r}"
    assert write_message == _NOT_IMPLEMENTED, f"PutBucketLogging gave message {write_message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
