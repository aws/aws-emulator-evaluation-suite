"""directory-bucket-name-over-sixty-three-characters-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-over-sixty-three-characters-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_MAX_NAME = 63

# Zone IDs that host directory buckets, per Region (S3 Express One Zone Availability Zones);
# the Region keys are the documented table, not a pinned Region.
_ZONES_BY_REGION = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the create was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sized_name(stem: str, suffix: str, length: int) -> str:
    """``stem`` padded with digits so that stem + suffix is exactly ``length`` characters."""
    pad = length - len(stem) - len(suffix)
    assert pad >= 1, f"the stem {stem!r} leaves no room for a {length}-character name"
    return f"{stem}{'7' * pad}{suffix}"


def _in_listing(control, stem: str) -> list[str]:
    found = []
    for page in control.get_paginator("list_directory_buckets").paginate():
        found += [b["Name"] for b in page.get("Buckets", []) if b["Name"].startswith(stem)]
    return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket name, its --zone-id--x-s3 suffix included, is at most 63 characters:
    a 63-character name is created and listed, and the same name one character longer is refused.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zone = _ZONES_BY_REGION.get(ctx.region)
    assert zone, f"no directory-bucket Zone ID is documented here for {ctx.region!r}"
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    config = {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
    }
    stem = ctx.unique_name("sim2real-dl-")
    suffix = f"--{zone}--x-s3"

    at_limit = _sized_name(stem, suffix, _MAX_NAME)
    over = _sized_name(stem, suffix, _MAX_NAME + 1)
    assert len(at_limit) == _MAX_NAME and len(over) == _MAX_NAME + 1, (
        f"name lengths were {len(at_limit)} and {len(over)}")

    control.create_bucket(Bucket=at_limit, CreateBucketConfiguration=config)
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=at_limit), "NoSuchBucket"))
    control.head_bucket(Bucket=at_limit)

    # Registered first: a create that is wrongly accepted is still deleted. A name past the
    # limit cannot exist, so its delete answers InvalidBucketName.
    ctx.on_cleanup(_teardown(
        lambda: control.delete_bucket(Bucket=over), "NoSuchBucket", "InvalidBucketName"))
    code, message = _refusal(
        lambda: control.create_bucket(Bucket=over, CreateBucketConfiguration=config))
    assert (code, message) == ("InvalidBucketName", "The specified bucket is not valid."), (
        f"a {len(over)}-character directory bucket name answered {code!r}: {message!r}")

    # A new bucket may list a moment after its create: poll until it does.
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30.0))
    while True:
        listed = _in_listing(control, stem)
        if listed == [at_limit] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [at_limit], (
        f"ListDirectoryBuckets under the run's stem read {listed!r}, expected only the "
        f"{_MAX_NAME}-character name")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
