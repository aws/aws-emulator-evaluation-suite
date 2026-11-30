"""create-directory-bucket-local-zone-type-naming-an-availability-zone-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-directory-bucket-local-zone-type-naming-an-availability-zone-rejected"
GROUP = "directory-bucket-location"
SERVICES = ["s3"]

# Availability Zone IDs (physical, the same in every account) that host directory buckets.
_AZ_IDS = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _listed(s3):
    """Names of every directory bucket the account lists."""
    names = []
    for page in s3.get_paginator("list_directory_buckets").paginate():
        names.extend(b["Name"] for b in page.get("Buckets") or [])
    return names


def _drop(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateBucket to be refused, it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket's Location of Type LocalZone must name a Local Zone: naming an Availability
    Zone ID is refused and creates nothing, while Type AvailabilityZone with that same ID succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/create-directory-bucket-LZ.html
    """
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    zones = _AZ_IDS.get(ctx.region)
    assert zones, f"no directory-bucket Availability Zone IDs known for {ctx.region!r}"
    zone = zones[0]
    bucket = f"{ctx.unique_name('sim2real-lzt')}--{zone}--x-s3"
    # Registered first: a target that wrongly accepts the refused create leaves a bucket to delete.
    ctx.on_cleanup(lambda b=bucket: _drop(s3, b))

    got = _refusal(
        lambda: s3.create_bucket(
            Bucket=bucket,
            CreateBucketConfiguration={
                "Location": {"Type": "LocalZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleLocalZone"},
            },
        )
    )
    expected = ("InvalidRequest", "Invalid Data Redundancy value for Bucket configuration.")
    assert got == expected, f"a LocalZone location naming {zone!r} answered {got!r}, expected {expected!r}"
    assert bucket not in _listed(s3), "the refused LocalZone create left a directory bucket listed"

    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30.0))
    while bucket not in _listed(s3):
        assert time.monotonic() < deadline, "the AvailabilityZone create of the same name never listed"
        time.sleep(2)
    head = ctx.client("s3").head_bucket(Bucket=bucket)
    located = (head.get("BucketLocationType"), head.get("BucketLocationName"))
    assert located == ("AvailabilityZone", zone), (
        f"HeadBucket placed the bucket at {located!r}, expected ('AvailabilityZone', {zone!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
