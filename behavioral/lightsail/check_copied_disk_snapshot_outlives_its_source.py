"""copied-disk-snapshot-outlives-its-source."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copied-disk-snapshot-outlives-its-source"
GROUP = "snapshots"
SERVICES = ["lightsail"]

_GONE = ("NotFoundException",)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """A wait bound under what is left of the run, keeping room for teardown."""
    return max(30.0, min(cap_s, ctx.time_left() - 90.0))


def _zone(ls, region: str) -> str:
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    mine = [r for r in regions if r["name"] == region]
    assert len(mine) == 1, f"GetRegions listed {len(mine)} entries named {region!r}"
    zones = sorted(z["zoneName"] for z in mine[0]["availabilityZones"] if z["state"] == "available")
    assert zones, f"no available zone in {region!r}: {mine[0]['availabilityZones']!r}"
    return zones[0]


def _await(read, field: str, want: str, budget_s: float) -> dict:
    """Poll ``read()`` until ``field`` equals ``want``; an ``error`` state stops at once."""
    deadline = time.monotonic() + budget_s
    while True:
        item = read()
        if item[field] == want:
            return item
        assert item[field] != "error", f"resource reached state 'error': {item!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} still {item[field]!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(2)


def _await_gone(read, budget_s: float) -> tuple[str, str]:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _listed_snapshot_names(ls) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = ls.get_disk_snapshots(**({"pageToken": token} if token else {}))
        names.update(s["name"] for s in page.get("diskSnapshots", []))
        token = page.get("nextPageToken")
        if not token:
            return names


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A disk snapshot copied in its own Region stays a completed, restorable snapshot carrying the
    source disk's lineage after both the source snapshot and the disk are deleted.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    disk = ctx.unique_name("sim2real-behav-lscp-disk-")
    source = ctx.unique_name("sim2real-behav-lscp-src-")
    copy = ctx.unique_name("sim2real-behav-lscp-dst-")
    restored = ctx.unique_name("sim2real-behav-lscp-rst-")
    label = [{"key": "sim2real", "value": CHECK}]

    ls.create_disk(diskName=disk, availabilityZone=zone, sizeInGb=8, tags=label)
    ctx.on_cleanup(_teardown(lambda n=disk: ls.delete_disk(diskName=n), *_GONE))
    made = _await(lambda: ls.get_disk(diskName=disk)["disk"], "state", "available", _budget_s(ctx, 240))
    disk_arn = made["arn"]
    assert disk_arn.startswith(f"arn:aws:lightsail:{ctx.region}:{ctx.account}:Disk/"), (
        f"disk ARN has an unexpected shape: {disk_arn!r}"
    )

    ls.create_disk_snapshot(diskName=disk, diskSnapshotName=source, tags=label)
    ctx.on_cleanup(_teardown(lambda n=source: ls.delete_disk_snapshot(diskSnapshotName=n), *_GONE))
    src = _await(lambda: ls.get_disk_snapshot(diskSnapshotName=source)["diskSnapshot"],
                 "state", "completed", _budget_s(ctx, 600))

    ops = ls.copy_snapshot(sourceSnapshotName=source, targetSnapshotName=copy, sourceRegion=ctx.region)
    ctx.on_cleanup(_teardown(lambda n=copy: ls.delete_disk_snapshot(diskSnapshotName=n), *_GONE))
    started = ops["operations"]
    assert [(o["operationType"], o["resourceName"], o["resourceType"]) for o in started] == [
        ("CopySnapshot", copy, "DiskSnapshot")
    ], f"CopySnapshot reported operations {started!r}"

    dup = _await(lambda: ls.get_disk_snapshot(diskSnapshotName=copy)["diskSnapshot"],
                 "state", "completed", _budget_s(ctx, 600))
    assert dup["arn"] != src["arn"], f"the copy reuses the source snapshot's ARN {src['arn']!r}"
    assert dup["arn"].startswith(f"arn:aws:lightsail:{ctx.region}:{ctx.account}:DiskSnapshot/"), (
        f"copy ARN has an unexpected shape: {dup['arn']!r}"
    )

    # The source snapshot and its disk go first: the copy must not depend on either.
    ls.delete_disk_snapshot(diskSnapshotName=source)
    _await_gone(lambda: ls.get_disk_snapshot(diskSnapshotName=source), _budget_s(ctx, 120))
    ls.delete_disk(diskName=disk)
    _await_gone(lambda: ls.get_disk(diskName=disk), _budget_s(ctx, 120))

    after = ls.get_disk_snapshot(diskSnapshotName=copy)["diskSnapshot"]
    lineage = (after["state"], after["fromDiskName"], after["fromDiskArn"], after["sizeInGb"],
               after["isFromAutoSnapshot"])
    assert lineage == ("completed", disk, disk_arn, 8, False), (
        f"after its source was deleted the copy reads (state, fromDiskName, fromDiskArn, sizeInGb, "
        f"isFromAutoSnapshot) = {lineage!r}"
    )
    listed = _listed_snapshot_names(ls)
    assert copy in listed and source not in listed, (
        f"GetDiskSnapshots lists copy={copy in listed!r}, deleted source={source in listed!r}"
    )

    ls.create_disk_from_snapshot(diskName=restored, diskSnapshotName=copy, availabilityZone=zone,
                                 sizeInGb=8, tags=label)
    ctx.on_cleanup(_teardown(lambda n=restored: ls.delete_disk(diskName=n), *_GONE))
    back = _await(lambda: ls.get_disk(diskName=restored)["disk"], "state", "available",
                  _budget_s(ctx, 300))
    assert (back["sizeInGb"], back["isAttached"]) == (8, False), (
        f"disk restored from the copy reads (sizeInGb, isAttached) = "
        f"{(back['sizeInGb'], back['isAttached'])!r}"
    )

    ls.delete_disk(diskName=restored)
    _await_gone(lambda: ls.get_disk(diskName=restored), _budget_s(ctx, 120))
    ls.delete_disk_snapshot(diskSnapshotName=copy)
    code, message = _await_gone(lambda: ls.get_disk_snapshot(diskSnapshotName=copy), _budget_s(ctx, 120))
    # The message is graded as a template, with the generated snapshot name masked.
    template = message.replace(copy, "<name>")
    assert (code, template) == ("NotFoundException", "The DiskSnapshot does not exist: <name>"), (
        f"reading the deleted copy answered code {code!r}, message template {template!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
