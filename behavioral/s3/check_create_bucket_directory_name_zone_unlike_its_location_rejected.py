"""create-bucket-directory-name-zone-unlike-its-location-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-directory-name-zone-unlike-its-location-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# Two Availability Zone IDs per Region that host directory buckets; the IDs are account-neutral.
_ZONES_BY_REGION = {"us-west-2": ("usw2-az1", "usw2-az3"), "us-east-1": ("use1-az4", "use1-az5")}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _control(ctx):
    """An S3 client for bucket-level directory bucket calls, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _directory_buckets(control):
    """Every directory bucket name in the Region, paginated."""
    pages = control.get_paginator("list_directory_buckets").paginate()
    return {b["Name"] for page in pages for b in page.get("Buckets", [])}


def _config(zone):
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses a directory bucket whose name's zone ID differs from the Availability
    Zone it is created in, creating nothing; the same base name with the matching zone succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zones = _ZONES_BY_REGION.get(ctx.region)
    assert zones, f"no directory bucket Availability Zones are known for region {ctx.region!r}"
    home, other = zones
    control = _control(ctx)
    base = ctx.unique_name("sim2real-dirname-")
    wrong = f"{base}--{other}--x-s3"
    right = f"{base}--{home}--x-s3"

    # Registered first so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=wrong), "NoSuchBucket"))
    got = _refusal(lambda: control.create_bucket(Bucket=wrong,
                                                 CreateBucketConfiguration=_config(home)))
    assert got == ("InvalidRequest", "Invalid Name value for Location configuration."), (
        f"a name carrying zone {other!r} created in zone {home!r} was answered {got!r}"
    )

    control.create_bucket(Bucket=right, CreateBucketConfiguration=_config(home))
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=right), "NoSuchBucket"))

    # A listing may trail the create; poll until the created bucket is listed.
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    listed = _directory_buckets(control)
    while right not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _directory_buckets(control)
    assert right in listed, "the bucket created with its matching zone is missing from the listing"
    assert wrong not in listed, "the refused directory bucket name appears in the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
