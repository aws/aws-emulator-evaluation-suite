"""directory-bucket-in-an-unsupported-zone-id-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-in-an-unsupported-zone-id-rejected"
GROUP = "bucket-placement"
SERVICES = ["s3"]

# Per Region: (an AZ id S3 Express One Zone supports, an AZ id of the Region it does not).
# Each pair follows that Region's row of the "S3 Express One Zone Availability Zones and Regions"
# table (s3-express-Endpoints.html): the first id is listed there, the second is not.
_ZONES = {
    # row: use1-az4, use1-az5, use1-az6
    "us-east-1": ("use1-az4", "use1-az1"),
    # row: use2-az1, use2-az2
    "us-east-2": ("use2-az1", "use2-az3"),
    # row: usw1-az1
    "us-west-1": ("usw1-az1", "usw1-az3"),
    # row: usw2-az1, usw2-az3, usw2-az4
    "us-west-2": ("usw2-az1", "usw2-az2"),
    # row: euw1-az1, euw1-az3
    "eu-west-1": ("euw1-az1", "euw1-az2"),
    # row: euc1-az1, euc1-az2
    "eu-central-1": ("euc1-az1", "euc1-az3"),
    # row: apne1-az1, apne1-az4
    "ap-northeast-1": ("apne1-az1", "apne1-az2"),
    # row: apse1-az1
    "ap-southeast-1": ("apse1-az1", "apse1-az2"),
    # row: apse2-az1
    "ap-southeast-2": ("apse2-az1", "apse2-az2"),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _config(zone: str) -> dict:
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }


def _directory_buckets(ctl) -> set:
    names: set = set()
    for page in ctl.get_paginator("list_directory_buckets").paginate():
        names.update(b["Name"] for b in page.get("Buckets", []))
    return names


def _remove(ctl, bucket: str) -> None:
    try:
        ctl.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses a directory bucket in an AZ id of the Region that S3 Express One Zone
    does not serve, and creates nothing, while a supported AZ id of the same Region succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-Endpoints.html
    """
    pair = _ZONES.get(ctx.region)
    assert pair, f"no supported and unsupported AZ id pair is listed for region {ctx.region!r}"
    supported, unsupported = pair
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    base = ctx.unique_name("sim2real-dz")

    good = f"{base}a--{supported}--x-s3"
    ctl.create_bucket(Bucket=good, CreateBucketConfiguration=_config(supported))
    ctx.on_cleanup(lambda b=good: _remove(ctl, b))
    ctl.head_bucket(Bucket=good)

    bad = f"{base}b--{unsupported}--x-s3"
    try:
        created = ctl.create_bucket(Bucket=bad, CreateBucketConfiguration=_config(unsupported))
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        code, message = err.get("Code"), err.get("Message")
    else:
        ctx.on_cleanup(lambda b=bad: _remove(ctl, b))
        raise AssertionError(f"a directory bucket in {unsupported!r} was created: {created!r}")
    assert (code, message, status) == (
        "InvalidBucketName",
        "The specified bucket is not valid.",
        400,
    ), (
        f"a directory bucket in {unsupported!r} answered {(code, message, status)!r}"
    )

    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) / 4))
    while True:
        listed = _directory_buckets(ctl)
        if good in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert good in listed, "the bucket in the supported AZ id is missing from ListDirectoryBuckets"
    assert bad not in listed, "the refused bucket is listed by ListDirectoryBuckets"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
