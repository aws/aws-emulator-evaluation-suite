"""directory-bucket-config-on-name-without-x-s3-suffix-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-config-on-name-without-x-s3-suffix-rejected"
GROUP = "naming"
SERVICES = ["s3"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _control(ctx):
    """S3 for directory-bucket control calls, which take no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refused_create(ctx, s3, name: str, zone_id: str):
    """(code, message) of a refused directory-bucket create; an accepted one is torn down and fails."""
    try:
        got = s3.create_bucket(Bucket=name, CreateBucketConfiguration=_directory_config(zone_id))
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _drop(s3, name))
    raise AssertionError(f"creating {name!r} in zone {zone_id!r} was accepted: {got!r}")


def _directory_config(zone_id: str) -> dict:
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone_id},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }


def _drop(s3, name: str) -> None:
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _missing(s3, name: str) -> str:
    """The status HeadBucket answers for a bucket expected not to exist."""
    try:
        got = s3.head_bucket(Bucket=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"HeadBucket found {name!r}: {got!r}")


def _directory_names(s3) -> set:
    names = set()
    for page in s3.get_paginator("list_directory_buckets").paginate():
        names.update(b["Name"] for b in page.get("Buckets", []))
    return names


def _listed(ctx, s3, name: str) -> None:
    """Poll ListDirectoryBuckets until it names ``name``; listing may trail the create."""
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 60.0))
    while name not in _directory_names(s3):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListDirectoryBuckets never listed {name!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Directory bucket configuration sent for a name lacking the --zone-id--x-s3 suffix is
    refused and creates nothing; the same base with the suffix becomes a directory bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    s3 = _control(ctx)
    ec2 = ctx.client("ec2")
    zone_ids = sorted(
        z["ZoneId"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zone_ids, "the region lists no available zone"
    base = ctx.unique_name("sim2real-dirsfx-").lower().rstrip("-")

    # Not every zone serves directory buckets: take the first that accepts one.
    home = None
    refusals = {}
    for zone_id in zone_ids:
        name = f"{base}--{zone_id}--x-s3"
        try:
            s3.create_bucket(Bucket=name, CreateBucketConfiguration=_directory_config(zone_id))
        except ClientError as exc:
            refusals[zone_id] = exc.response["Error"]["Code"]
            continue
        ctx.on_cleanup(lambda n=name: _drop(s3, n))
        home = zone_id
        break
    assert home, f"no zone accepted a directory bucket: {refusals!r}"

    bare = f"{base}-plain"
    got = _refused_create(ctx, s3, bare, home)
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate "
                   "against our published schema"), (
        f"a Directory configuration for the unsuffixed name {bare!r} answered {got!r}"
    )
    missing = _missing(s3, bare)
    assert missing == "404", f"HeadBucket on the refused name {bare!r} answered {missing!r}"
    assert bare not in _directory_names(s3), f"the refused name {bare!r} is listed"

    # The legal neighbour: the same name with its zone suffix.
    fixed = f"{bare}--{home}--x-s3"
    s3.create_bucket(Bucket=fixed, CreateBucketConfiguration=_directory_config(home))
    ctx.on_cleanup(lambda n=fixed: _drop(s3, n))
    _listed(ctx, s3, fixed)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
