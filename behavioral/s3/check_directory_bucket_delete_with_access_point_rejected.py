"""directory-bucket-delete-with-access-point-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-access-point-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3", "s3control"]

# Documented S3 Express One Zone zone IDs, keyed by Region.
_ZONE_IDS = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-1": ("usw1-az1",),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "eu-central-1": ("euc1-az1", "euc1-az2"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
    "ap-northeast-2": ("apne2-az3",),
    "ap-southeast-1": ("apse1-az1",),
    "ap-southeast-2": ("apse2-az1",),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refused(fn):
    """The (code, message) a refused ``fn`` raises; it raises itself when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _guarded(fn, *gone):
    """A cleanup that tolerates only the resource's own not-found codes."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _own_directory_buckets(bucket_ops, name):
    pages = bucket_ops.get_paginator("list_directory_buckets").paginate()
    return [b["Name"] for page in pages for b in page.get("Buckets", []) if b["Name"] == name]


def _until(ctx, probe, what):
    """Poll ``probe`` until truthy, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        if probe():
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _access_point_gone(control, account, name):
    try:
        control.get_access_point(AccountId=account, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchAccessPoint":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteBucket refuses a directory bucket while an access point is attached and leaves it in
    place; once the access point is deleted, the same DeleteBucket removes the bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-delete.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-directory-buckets-delete.html
    """
    bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    control = ctx.client("s3control")
    zones = _ZONE_IDS.get(ctx.region)
    assert zones, f"region {ctx.region!r} has no documented S3 Express One Zone zone ID"

    stem = ctx.unique_name("sim2real-dap-")
    bucket = zone = None
    attempts = []
    for candidate in zones:
        name = f"{stem}--{candidate}--x-s3"
        try:
            bucket_ops.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": candidate},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            attempts.append((candidate, exc.response["Error"]["Code"]))
            continue
        bucket, zone = name, candidate
        break
    assert bucket, f"every documented zone refused the directory bucket: {attempts!r}"
    ctx.on_cleanup(_guarded(lambda: bucket_ops.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    access_point = f"{stem}--{zone}--xa-s3"
    control.create_access_point(AccountId=ctx.account, Name=access_point, Bucket=bucket)
    ctx.on_cleanup(_guarded(
        lambda: control.delete_access_point(AccountId=ctx.account, Name=access_point),
        "NoSuchAccessPoint",
    ))
    attached = control.get_access_point(AccountId=ctx.account, Name=access_point)
    assert attached["Bucket"] == bucket, (
        f"the access point reports bucket {attached['Bucket']!r}, not the one it was created on"
    )

    got = _refused(lambda: bucket_ops.delete_bucket(Bucket=bucket))
    code, message = got
    assert code == "BucketHasAccessPointsAttached", (
        f"DeleteBucket with an attached access point answered {got!r}"
    )
    assert message == "Bucket has access points attached and cannot be deleted.", (
        f"DeleteBucket with an attached access point answered {got!r}"
    )
    bucket_ops.head_bucket(Bucket=bucket)
    assert _own_directory_buckets(bucket_ops, bucket) == [bucket], (
        "the refused DeleteBucket removed the directory bucket from ListDirectoryBuckets"
    )

    control.delete_access_point(AccountId=ctx.account, Name=access_point)
    _until(ctx, lambda: _access_point_gone(control, ctx.account, access_point),
           "the deleted access point to stop answering GetAccessPoint")

    bucket_ops.delete_bucket(Bucket=bucket)
    _until(ctx, lambda: not _own_directory_buckets(bucket_ops, bucket),
           "the deleted directory bucket to leave ListDirectoryBuckets")
    gone = _refused(lambda: bucket_ops.head_bucket(Bucket=bucket))
    assert gone == ("404", "Not Found"), f"HeadBucket on the deleted directory bucket answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
