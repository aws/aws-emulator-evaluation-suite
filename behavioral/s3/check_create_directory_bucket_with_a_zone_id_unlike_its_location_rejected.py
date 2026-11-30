"""create-directory-bucket-with-a-zone-id-unlike-its-location-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-directory-bucket-with-a-zone-id-unlike-its-location-rejected"
GROUP = "directory-bucket-naming"
SERVICES = ["s3"]

# Availability Zone IDs that serve S3 Express One Zone, from the S3 User Guide's endpoint table.
# AZ IDs name the same physical zone in every account.
_EXPRESS_ZONES = (
    ("us-east-1", ("use1-az4", "use1-az5", "use1-az6")),
    ("us-east-2", ("use2-az1", "use2-az2")),
    ("us-west-2", ("usw2-az1", "usw2-az3", "usw2-az4")),
    ("eu-north-1", ("eun1-az1", "eun1-az2", "eun1-az3")),
)

_SPEC = {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}


def _control(ctx):
    """S3 for bucket-level directory calls, which take SigV4 rather than an Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"S3 created a bucket it should refuse; it answered {answer!r}")


def _delete_if_present(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_names(s3) -> set:
    names = set()
    for page in s3.get_paginator("list_directory_buckets").paginate():
        names |= {b["Name"] for b in page.get("Buckets") or []}
    return names


def _create(s3, name: str, zone: str):
    return s3.create_bucket(
        Bucket=name,
        CreateBucketConfiguration={"Location": {"Type": "AvailabilityZone", "Name": zone},
                                   "Bucket": _SPEC},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket's name must carry the zone ID of the Location it is created in: the same
    base name ending in another zone's ID is refused and never listed, while the matching one is.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = dict(_EXPRESS_ZONES).get(ctx.region)
    assert zones, f"no S3 Express One Zone Availability Zone IDs are listed for {ctx.region!r}"
    s3 = _control(ctx)
    base = ctx.unique_name("sim2real-dirzone-")

    home, refusals = None, {}
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            _create(s3, name, zone)
        except ClientError as exc:
            refusals[zone] = exc.response["Error"]["Code"]
            continue
        ctx.on_cleanup(lambda n=name: _delete_if_present(s3, n))
        home = zone
        break
    assert home, f"no listed zone accepted a directory bucket named for itself: {refusals!r}"
    good = f"{base}--{home}--x-s3"
    assert good in _directory_names(s3), "the bucket named for its own zone is not listed"

    other = next(z for z in zones if z != home)
    wrong = f"{base}--{other}--x-s3"
    expected = ("InvalidRequest", "Invalid Name value for Location configuration.")
    # registered first: a target that wrongly creates the bucket must still have it deleted
    ctx.on_cleanup(lambda: _delete_if_present(s3, wrong))
    got = _refusal(lambda: _create(s3, wrong, home))
    assert got == expected, (
        f"a name ending in another zone's ID with Location {home!r} gave {got!r}, expected {expected!r}")
    assert wrong not in _directory_names(s3), "the refused directory bucket is listed anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
