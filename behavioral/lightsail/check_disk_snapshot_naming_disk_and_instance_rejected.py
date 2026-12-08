"""disk-snapshot-naming-disk-and-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disk-snapshot-naming-disk-and-instance-rejected"
GROUP = "validation"
SERVICES = ["lightsail"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 60.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _snapshot_names(ls) -> set:
    pages = ls.get_paginator("get_disk_snapshots").paginate()
    return {s["name"] for page in pages for s in page["diskSnapshots"]}


def _zone(ls, region: str) -> str:
    """The first available Lightsail Availability Zone of ``region``, as GetRegions reports it."""
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"]
        for r in regions if r["name"] == region
        for z in r.get("availabilityZones", []) if z.get("state") == "available"
    )
    assert zones, f"GetRegions reports no available zone in {region!r}"
    return zones[0]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDiskSnapshot refuses a request naming both a source disk and a source instance, which
    the API documents as mutually exclusive, and creates nothing; the disk alone is accepted.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_CreateDiskSnapshot.html
    """
    ls = ctx.client("lightsail")
    disk = ctx.unique_name("sim2real-behav-lsxdisk-")
    instance = ctx.unique_name("sim2real-behav-lsxinst-")
    snap = ctx.unique_name("sim2real-behav-lsxsnap-")
    label = [{"key": "sim2real", "value": CHECK}]

    ls.create_disk(diskName=disk, availabilityZone=_zone(ls, ctx.region), sizeInGb=8, tags=label)
    ctx.on_cleanup(_teardown(lambda: ls.delete_disk(diskName=disk), "NotFoundException"))
    _wait_for(
        ctx, lambda: ls.get_disk(diskName=disk)["disk"]["state"], lambda s: s == "available",
        "disk state",
    )
    # Registered before the refused call, so a target that wrongly accepts it is still cleaned up.
    ctx.on_cleanup(
        _teardown(lambda: ls.delete_disk_snapshot(diskSnapshotName=snap), "NotFoundException")
    )

    code, message = _refusal(
        lambda: ls.create_disk_snapshot(
            diskName=disk, instanceName=instance, diskSnapshotName=snap, tags=label
        )
    )
    exclusive = (
        "Only 1 of the following parameters can be provided in the same request: "
        "diskName and instanceName."
    )
    assert (code, message) == ("InvalidInputException", exclusive), (
        f"naming both a disk and an instance answered {(code, message)!r}"
    )
    assert snap not in _snapshot_names(ls), "the refused request still created a disk snapshot"
    code, message = _refusal(lambda: ls.get_disk_snapshot(diskSnapshotName=snap))
    # Graded by template: the run's own name is masked before the exact comparison.
    template = message.replace(snap, "<name>")
    assert (code, template) == ("NotFoundException", "The DiskSnapshot does not exist: <name>"), (
        f"GetDiskSnapshot after the refusal answered {(code, message)!r}"
    )

    ls.create_disk_snapshot(diskName=disk, diskSnapshotName=snap, tags=label)
    made = _wait_for(
        ctx, lambda: ls.get_disk_snapshot(diskSnapshotName=snap)["diskSnapshot"],
        lambda s: s["state"] == "completed", "disk snapshot state",
    )
    assert made["fromDiskName"] == disk, (
        f"the snapshot taken of the disk alone names source {made['fromDiskName']!r}"
    )
    assert snap in _snapshot_names(ls), "GetDiskSnapshots does not list the accepted snapshot"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
