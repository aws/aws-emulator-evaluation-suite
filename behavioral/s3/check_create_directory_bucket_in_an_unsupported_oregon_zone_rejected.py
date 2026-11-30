"""create-directory-bucket-in-an-unsupported-oregon-zone-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-directory-bucket-in-an-unsupported-oregon-zone-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# The documented S3 Express One Zone zones of each Region, and a zone of it they exclude.
_ZONES = {"us-west-2": (("usw2-az1", "usw2-az3", "usw2-az4"), "usw2-az2")}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _directory_config(zone: str) -> dict:
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
    }


def _directory_buckets(control, prefix: str) -> set:
    names = set()
    for page in control.get_paginator("list_directory_buckets").paginate():
        names.update(b["Name"] for b in page.get("Buckets", []) if b["Name"].startswith(prefix))
    return names


def _listed_until(ctx, control, prefix: str, want: set) -> set:
    """The run's directory buckets, polled until they equal ``want`` or the wait runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (left or 120.0) - 60.0))
    while True:
        names = _directory_buckets(control, prefix)
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A directory bucket in a zone of the Region that S3 Express One Zone does not serve is refused
    and never listed, while the same bucket is created in each documented zone of the Region.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-Endpoints.html
    """
    zones = _ZONES.get(ctx.region)
    assert zones is not None, f"no documented S3 Express One Zone zones for Region {ctx.region!r}"
    served, excluded = zones
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    base = ctx.unique_name("sim2real-dbz-")

    made = set()
    for zone in served:
        name = f"{base}--{zone}--x-s3"
        control.create_bucket(Bucket=name, CreateBucketConfiguration=_directory_config(zone))
        ctx.on_cleanup(_teardown(lambda b=name: control.delete_bucket(Bucket=b), "NoSuchBucket"))
        made.add(name)

    bad = f"{base}--{excluded}--x-s3"
    try:
        result = control.create_bucket(
            Bucket=bad, CreateBucketConfiguration=_directory_config(excluded)
        )
    except ClientError as exc:
        refused = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(_teardown(lambda b=bad: control.delete_bucket(Bucket=b), "NoSuchBucket"))
        raise AssertionError(f"a directory bucket was created in {excluded}: {result!r}")
    assert refused == ("InvalidBucketName", "The specified bucket is not valid."), (
        f"creating a directory bucket in {excluded} answered {refused!r}"
    )

    listed = _listed_until(ctx, control, base, made)
    assert listed == made, (
        f"{len(listed)} directory bucket(s) listed under the run's prefix, expected the "
        f"{len(made)} in {list(served)!r}; excluded zone listed: {any(excluded in n for n in listed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
