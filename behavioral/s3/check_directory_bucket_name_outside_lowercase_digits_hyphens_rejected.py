"""directory-bucket-name-outside-lowercase-digits-hyphens-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-outside-lowercase-digits-hyphens-rejected"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone in us-west-2 (the guide's Endpoints table). Zone IDs are
# physical and the same in every account, unlike zone names.
_EXPRESS_ZONES = ("usw2-az1", "usw2-az3", "usw2-az4")
_INVALID = "The specified bucket is not valid."


def _control(ctx):
    """Client for bucket-level calls on a directory bucket, which need no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _directory_config(zone: str) -> dict:
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }


def _drop_bucket(ctl, name: str) -> None:
    try:
        ctl.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listed(ctl, name: str) -> bool:
    for page in ctl.get_paginator("list_directory_buckets").paginate():
        if any(b["Name"] == name for b in page.get("Buckets", [])):
            return True
    return False


def _settle_listed(ctx, ctl, name: str, want: bool) -> bool:
    """Poll the listing until ``name``'s presence equals ``want``; returns the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (left or 60.0) - 30.0))
    while True:
        seen = _listed(ctl, name)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _refused(ctx, ctl, name: str, zone: str):
    """(code, message) of a CreateBucket for ``name``; an accepted create is cleaned up and fails."""
    try:
        ctl.create_bucket(Bucket=name, CreateBucketConfiguration=_directory_config(zone))
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda n=name: _drop_bucket(ctl, n))
    raise AssertionError(f"CreateBucket accepted the directory bucket name {name!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket name holds only lowercase letters, digits and hyphens: an uppercase
    letter, an underscore or a period in the base name is refused, while the all-lowercase
    neighbour in the same zone is created and listed.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    ctl = _control(ctx)
    head, tail = ctx.unique_name("sim2real-dbn-"), ctx.unique_name("q")

    zone, name, last = None, None, None
    for candidate in _EXPRESS_ZONES:
        attempt = f"{head}-{tail}--{candidate}--x-s3"
        try:
            ctl.create_bucket(Bucket=attempt, CreateBucketConfiguration=_directory_config(candidate))
        except ClientError as exc:
            last = exc.response["Error"]
            continue
        ctx.on_cleanup(lambda n=attempt: _drop_bucket(ctl, n))
        zone, name = candidate, attempt
        break
    assert name is not None, f"no zone in {_EXPRESS_ZONES!r} accepted a valid directory bucket: {last!r}"
    assert _settle_listed(ctx, ctl, name, True), f"the valid directory bucket {name!r} is missing from ListDirectoryBuckets"

    variants = {
        "an uppercase letter": f"{head}-{tail.upper()}--{zone}--x-s3",
        "an underscore": f"{head}_{tail}--{zone}--x-s3",
        "a period": f"{head}.{tail}--{zone}--x-s3",
    }
    for why, bad in variants.items():
        got = _refused(ctx, ctl, bad, zone)
        assert got == ("InvalidBucketName", _INVALID), (
            f"a base name with {why} gave {got!r}, expected ('InvalidBucketName', {_INVALID!r})"
        )
        assert not _listed(ctl, bad), f"the refused name with {why} appears in ListDirectoryBuckets"

    ctl.delete_bucket(Bucket=name)
    assert not _settle_listed(ctx, ctl, name, False), f"the deleted directory bucket {name!r} is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
