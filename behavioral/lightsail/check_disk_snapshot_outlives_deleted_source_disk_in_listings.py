"""disk-snapshot-outlives-deleted-source-disk-in-listings."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disk-snapshot-outlives-deleted-source-disk-in-listings"
GROUP = "state"
SERVICES = ["lightsail"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 60.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _all_disks(ls) -> list:
    return [d for page in ls.get_paginator("get_disks").paginate() for d in page["disks"]]


def _all_disk_snapshots(ls) -> list:
    pages = ls.get_paginator("get_disk_snapshots").paginate()
    return [s for page in pages for s in page["diskSnapshots"]]


def _named(items: list, name: str) -> list:
    return [i for i in items if i["name"] == name]


def _not_found(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a not-found refusal, but the read succeeded: {result!r}")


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDisks and GetDiskSnapshots list a created disk and its snapshot; deleting the disk drops it
    from GetDisks only, and the snapshot keeps listing its source until it is deleted itself.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetDisks.html
    """
    ls = ctx.client("lightsail")
    disk = ctx.unique_name("sim2real-behav-lsvol-")
    snap = ctx.unique_name("sim2real-behav-lsvolsnap-")
    label = [{"key": "sim2real", "value": CHECK}]

    ls.create_disk(diskName=disk, availabilityZone=_zone(ls, ctx.region), sizeInGb=8, tags=label)
    ctx.on_cleanup(_teardown(lambda: ls.delete_disk(diskName=disk), "NotFoundException"))
    got = _wait_for(
        ctx, lambda: ls.get_disk(diskName=disk)["disk"], lambda d: d["state"] == "available",
        "disk state",
    )
    disk_arn = got["arn"]
    assert re.fullmatch(rf"arn:aws:lightsail:{ctx.region}:{ctx.account}:Disk/{_UUID}", disk_arn), (
        f"GetDisk returned an ARN of an unexpected shape: {disk_arn!r}"
    )

    listed = _named(_all_disks(ls), disk)
    assert len(listed) == 1, f"GetDisks listed the new disk {len(listed)} times, expected once"
    entry = listed[0]
    assert (entry["arn"], entry["sizeInGb"], entry["state"], entry["isAttached"]) == (
        disk_arn, 8, "available", False,
    ), f"GetDisks entry disagrees with GetDisk: {entry!r}"

    ls.create_disk_snapshot(diskName=disk, diskSnapshotName=snap, tags=label)
    ctx.on_cleanup(
        _teardown(lambda: ls.delete_disk_snapshot(diskSnapshotName=snap), "NotFoundException")
    )
    shot = _wait_for(
        ctx, lambda: ls.get_disk_snapshot(diskSnapshotName=snap)["diskSnapshot"],
        lambda s: s["state"] == "completed", "disk snapshot state",
    )
    snap_arn = shot["arn"]
    assert re.fullmatch(
        rf"arn:aws:lightsail:{ctx.region}:{ctx.account}:DiskSnapshot/{_UUID}", snap_arn
    ), f"GetDiskSnapshot returned an ARN of an unexpected shape: {snap_arn!r}"

    snaps = _named(_all_disk_snapshots(ls), snap)
    assert len(snaps) == 1, f"GetDiskSnapshots listed the snapshot {len(snaps)} times, expected once"
    s = snaps[0]
    assert (s["arn"], s["fromDiskName"], s["fromDiskArn"], s["sizeInGb"]) == (
        snap_arn, disk, disk_arn, 8,
    ), f"GetDiskSnapshots entry does not name its source disk: {s!r}"

    ls.delete_disk(diskName=disk)
    gone = _wait_for(
        ctx, lambda: _named(_all_disks(ls), disk), lambda found: not found,
        "deleted disk in GetDisks",
    )
    assert gone == [], f"GetDisks still lists the deleted disk: {gone!r}"
    code, message = _not_found(lambda: ls.get_disk(diskName=disk))
    # Graded by template: the run's own name is masked before the exact comparison.
    template = message.replace(disk, "<name>")
    assert (code, template) == ("NotFoundException", "The Disk does not exist: <name>"), (
        f"GetDisk of the deleted disk answered {(code, message)!r}"
    )

    kept = _named(_all_disk_snapshots(ls), snap)
    assert len(kept) == 1, f"the snapshot left GetDiskSnapshots with its source disk: {kept!r}"
    k = kept[0]
    assert (k["state"], k["fromDiskName"], k["fromDiskArn"]) == ("completed", disk, disk_arn), (
        f"the snapshot changed when its source disk was deleted: {k!r}"
    )

    ls.delete_disk_snapshot(diskSnapshotName=snap)
    left = _wait_for(
        ctx, lambda: _named(_all_disk_snapshots(ls), snap), lambda found: not found,
        "deleted snapshot in GetDiskSnapshots",
    )
    assert left == [], f"GetDiskSnapshots still lists the deleted snapshot: {left!r}"
    code, message = _not_found(lambda: ls.get_disk_snapshot(diskSnapshotName=snap))
    # Graded by template: the run's own name is masked before the exact comparison.
    template = message.replace(snap, "<name>")
    assert (code, template) == ("NotFoundException", "The DiskSnapshot does not exist: <name>"), (
        f"GetDiskSnapshot of the deleted snapshot answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
