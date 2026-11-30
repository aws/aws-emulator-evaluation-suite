"""directory-bucket-head-bucket-reports-the-zone-and-region-its-name-encodes."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-head-bucket-reports-the-zone-and-region-its-name-encodes"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_ABSENT = ("NoSuchBucket", "The specified bucket does not exist.")


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(control) -> set:
    names = set()
    for page in control.get_paginator("list_directory_buckets").paginate():
        names.update(b["Name"] for b in page.get("Buckets", []))
    return names


def _directory_bucket(ctx, control, base: str) -> tuple:
    """A directory bucket ``base--<zone-id>--x-s3`` in the first zone that accepts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    refusals = []
    for zone_id in sorted(z["ZoneId"] for z in zones):
        name = f"{base}--{zone_id}--x-s3"
        try:
            control.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            })
        except ClientError as exc:
            refusals.append((zone_id, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda n=name: control.delete_bucket(Bucket=n), "NoSuchBucket"))
        return name, zone_id
    raise AssertionError(f"no Availability Zone accepted a directory bucket: {refusals!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """HeadBucket on a directory bucket named base--zone-id--x-s3 reports that zone as an
    AvailabilityZone location, the Region and the s3express ARN; a never-created name in the same
    zone and the bucket once deleted are not found."""
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = ctx.unique_name("sim2real-dhb")
    bucket, zone_id = _directory_bucket(ctx, control, base)

    head = s3.head_bucket(Bucket=bucket)
    seen = {k: head.get(k) for k in
            ("BucketLocationType", "BucketLocationName", "BucketRegion", "BucketArn")}
    want = {
        "BucketLocationType": "AvailabilityZone",
        "BucketLocationName": zone_id,
        "BucketRegion": ctx.region,
        "BucketArn": f"arn:{partition}:s3express:{ctx.region}:{ctx.account}:bucket/{bucket}",
    }
    assert seen == want, f"HeadBucket reported {seen!r}; expected {want!r}"
    assert head.get("AccessPointAlias") is False, (
        f"AccessPointAlias was {head.get('AccessPointAlias')!r}; a directory bucket reports false"
    )

    assert bucket in _listed(control), (
        "ListDirectoryBuckets does not list the bucket HeadBucket answered for"
    )

    sibling = f"{ctx.unique_name('sim2real-dhb')}--{zone_id}--x-s3"
    got = _refusal(lambda: s3.head_bucket(Bucket=sibling))
    assert got == _ABSENT, f"HeadBucket of a never-created name in that zone gave {got!r}"

    control.delete_bucket(Bucket=bucket)
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 60.0))
    while bucket in _listed(control):
        if time.monotonic() > deadline:
            raise AssertionError("the deleted bucket is still listed by ListDirectoryBuckets")
        time.sleep(2)
    # A client of its own holds no session opened before the delete, as for the sibling name.
    fresh = ctx.client("s3", config=Config(connect_timeout=30))
    got = _refusal(lambda: fresh.head_bucket(Bucket=bucket))
    assert got == _ABSENT, f"HeadBucket of the deleted bucket gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
