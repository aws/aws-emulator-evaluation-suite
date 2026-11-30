"""directory-bucket-name-naming-another-zone-rejected."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-naming-another-zone-rejected"
GROUP = "directory-bucket-naming"
SERVICES = ["s3"]

# Zone IDs that offer S3 Express One Zone, per Region; a zone ID names the same physical zone in
# every account.
EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
}


def _config(zone):
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
    }


def _delete_if_present(bucket_ops, name):
    try:
        bucket_ops.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _listed(bucket_ops, base):
    return sorted(
        b["Name"]
        for page in bucket_ops.get_paginator("list_directory_buckets").paginate()
        for b in page.get("Buckets", [])
        if b["Name"].startswith(f"{base}--")
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket's name carries the zone ID it is created in: a name whose suffix names
    one zone, created in another, is refused and nothing is created; the matching suffix works.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs are listed for region {ctx.region!r}"
    bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    base = ctx.unique_name("sim2real-dbzone-")
    home = None
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            bucket_ops.create_bucket(Bucket=name, CreateBucketConfiguration=_config(zone))
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda n=name: _delete_if_present(bucket_ops, n))
        home = zone
        break
    assert home, f"no zone in {ctx.region!r} accepted a directory bucket: {refused!r}"
    other = next(z for z in zones if z != home)

    # Break one thing: the name keeps the home zone's suffix but the location is another zone.
    mismatched = f"{ctx.unique_name('sim2real-dbzone-')}--{home}--x-s3"
    try:
        got = _refusal(lambda: bucket_ops.create_bucket(
            Bucket=mismatched, CreateBucketConfiguration=_config(other)
        ))
    finally:
        ctx.on_cleanup(lambda: _delete_if_present(bucket_ops, mismatched))
    assert got == (
        "InvalidRequest", "Invalid Name value for Location configuration."
    ), f"a name ending in {home!r} created in {other!r} answered {got!r}"

    # Effect absent: no bucket under the refused name exists.
    missing = _refusal(lambda: bucket_ops.head_bucket(Bucket=mismatched))
    assert missing[0] == "404", f"HeadBucket on the refused name answered {missing!r}"
    assert _listed(bucket_ops, mismatched.split("--")[0]) == [], (
        "ListDirectoryBuckets shows a bucket under the refused name"
    )

    # Positive control: the bucket whose suffix matches its location exists and answers.
    bucket_ops.head_bucket(Bucket=f"{base}--{home}--x-s3")
    assert _listed(bucket_ops, base) == [f"{base}--{home}--x-s3"], (
        "the bucket created with a matching zone suffix is not listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
