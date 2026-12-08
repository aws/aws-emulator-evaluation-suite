"""copy-snapshot-onto-existing-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-snapshot-onto-existing-name-rejected"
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


def _refusal(fn) -> tuple[str, str, str]:
    """``(code, message, detail code)`` of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("code", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zone(ls, region: str) -> str:
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    mine = [r for r in regions if r["name"] == region]
    assert len(mine) == 1, f"GetRegions listed {len(mine)} entries named {region!r}"
    zones = sorted(z["zoneName"] for z in mine[0]["availabilityZones"] if z["state"] == "available")
    assert zones, f"no available zone in {region!r}: {mine[0]['availabilityZones']!r}"
    return zones[0]


def _await(read, want: str, budget_s: float) -> dict:
    """Poll ``read()`` until its ``state`` equals ``want``; an ``error`` state stops at once."""
    deadline = time.monotonic() + budget_s
    while True:
        item = read()
        if item["state"] == want:
            return item
        assert item["state"] != "error", f"resource reached state 'error': {item!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"state still {item['state']!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(2)


def _snapshot_names(ls) -> list[str]:
    names: list[str] = []
    token = None
    while True:
        page = ls.get_disk_snapshots(**({"pageToken": token} if token else {}))
        names.extend(s["name"] for s in page.get("diskSnapshots", []))
        token = page.get("nextPageToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopySnapshot onto the name of an existing snapshot is refused with NameExists and leaves that
    snapshot untouched, while the same copy to a fresh name succeeds.
    """
    ls = ctx.client("lightsail")
    zone = _zone(ls, ctx.region)
    disk = ctx.unique_name("sim2real-behav-lsnx-disk-")
    source = ctx.unique_name("sim2real-behav-lsnx-src-")
    fresh = ctx.unique_name("sim2real-behav-lsnx-dst-")
    label = [{"key": "sim2real", "value": CHECK}]

    ls.create_disk(diskName=disk, availabilityZone=zone, sizeInGb=8, tags=label)
    ctx.on_cleanup(_teardown(lambda n=disk: ls.delete_disk(diskName=n), *_GONE))
    _await(lambda: ls.get_disk(diskName=disk)["disk"], "available", _budget_s(ctx, 240))

    ls.create_disk_snapshot(diskName=disk, diskSnapshotName=source, tags=label)
    ctx.on_cleanup(_teardown(lambda n=source: ls.delete_disk_snapshot(diskSnapshotName=n), *_GONE))
    before = _await(lambda: ls.get_disk_snapshot(diskSnapshotName=source)["diskSnapshot"],
                    "completed", _budget_s(ctx, 600))

    code, message, detail = _refusal(lambda: ls.copy_snapshot(sourceSnapshotName=source,
                                                              targetSnapshotName=source,
                                                              sourceRegion=ctx.region))
    # The message is graded as a template, with the generated snapshot name masked.
    template = message.replace(source, "<name>")
    assert (code, detail, template) == (
        "InvalidInputException", "NameExists", "Some names are already in use: <name>"
    ), f"copying a snapshot onto its own name answered code {code!r}, detail {detail!r}, message template {template!r}"

    held = ls.get_disk_snapshot(diskSnapshotName=source)["diskSnapshot"]
    kept = {k: held[k] for k in ("arn", "createdAt", "state", "fromDiskName", "sizeInGb")}
    assert kept == {k: before[k] for k in kept}, (
        f"the refused copy changed the existing snapshot: before {before!r}, after {held!r}"
    )
    assert _snapshot_names(ls).count(source) == 1, "the snapshot name is listed other than once"

    # Positive control: the identical request with an unused target name is accepted.
    ops = ls.copy_snapshot(sourceSnapshotName=source, targetSnapshotName=fresh, sourceRegion=ctx.region)
    ctx.on_cleanup(_teardown(lambda n=fresh: ls.delete_disk_snapshot(diskSnapshotName=n), *_GONE))
    assert [(o["operationType"], o["resourceName"]) for o in ops["operations"]] == [
        ("CopySnapshot", fresh)
    ], f"CopySnapshot to an unused name reported {ops['operations']!r}"
    dup = _await(lambda: ls.get_disk_snapshot(diskSnapshotName=fresh)["diskSnapshot"],
                 "completed", _budget_s(ctx, 600))
    assert (dup["fromDiskName"], dup["sizeInGb"]) == (disk, 8), (
        f"the accepted copy reads (fromDiskName, sizeInGb) = {(dup['fromDiskName'], dup['sizeInGb'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
