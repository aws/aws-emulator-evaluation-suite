"""directory-bucket-name-taken-in-its-zone-rejected."""

from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-taken-in-its-zone-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Re-creating a directory bucket you already own in its zone is refused with
    BucketAlreadyOwnedByYou, while the same base name in a second zone creates a separate bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs are listed for region {ctx.region!r}"
    bucket_ops = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    base = ctx.unique_name("sim2real-dbname-")
    created = []
    refused = []
    for zone in zones:
        if len(created) == 2:
            break
        name = f"{base}--{zone}--x-s3"
        try:
            bucket_ops.create_bucket(Bucket=name, CreateBucketConfiguration=_config(zone))
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda n=name: _delete_if_present(bucket_ops, n))
        created.append((zone, name))
    assert len(created) == 2, (
        f"two zones in {ctx.region!r} are needed; created {len(created)}, refused {refused!r}"
    )
    (first_zone, first), (_, second) = created

    # The base name was free in the second zone although the first zone already held it.
    deadline = time.monotonic() + 60.0
    while True:
        listed = _listed(bucket_ops, base)
        if listed == sorted([first, second]) or time.monotonic() > deadline:
            break
        left = ctx.time_left()
        if left is not None and left < 30.0:
            break
        time.sleep(2)
    assert listed == sorted([first, second]), (
        f"ListDirectoryBuckets showed {len(listed)} of the 2 buckets sharing one base name"
    )

    # The same full name in the same zone is already taken.
    code, message = _refusal(lambda: bucket_ops.create_bucket(
        Bucket=first, CreateBucketConfiguration=_config(first_zone)
    ))
    assert (code, message) == (
        "BucketAlreadyOwnedByYou",
        "Your previous request to create the named bucket succeeded and you already own it.",
    ), f"re-creating a directory bucket in its own zone answered {(code, message)!r}"

    # The refusal left both buckets in place and usable.
    assert _listed(bucket_ops, base) == sorted([first, second]), (
        "the refused create changed which buckets sharing the base name are listed"
    )
    for name in (first, second):
        bucket_ops.head_bucket(Bucket=name)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
