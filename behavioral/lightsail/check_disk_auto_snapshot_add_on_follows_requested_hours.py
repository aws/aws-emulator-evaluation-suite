"""disk-auto-snapshot-add-on-follows-requested-hours."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disk-auto-snapshot-add-on-follows-requested-hours"
GROUP = "auto-snapshots"
SERVICES = ["lightsail"]

_SDK_TAIL = "; Proxy: null)"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _drop_disk(ls, name: str):
    def undo() -> None:
        try:
            ls.delete_disk(diskName=name, forceDeleteAddOns=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, min(300.0, ctx.time_left() - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _zone(ls) -> str:
    """An available Availability Zone of the client's Region, as Lightsail lists it."""
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"] for r in regions for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert zones, f"GetRegions listed no available zone: {regions!r}"
    return zones[0]


def _hour_from_now(offset: int) -> str:
    return f"{(datetime.now(timezone.utc).hour + offset) % 24:02d}:00"


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A disk's AutoSnapshot add-on reports the daily hour each EnableAddOn asked for, keeps that
    hour once disabled, and reports no automatic snapshots; after a forced delete both reads refuse.
    """
    ls = ctx.client("lightsail")
    disk = ctx.unique_name("sim2real-behav-ls-hours-")
    zone = _zone(ls)

    ls.create_disk(
        diskName=disk, availabilityZone=zone, sizeInGb=8,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_drop_disk(ls, disk))
    _wait_for(ctx, lambda: ls.get_disk(diskName=disk)["disk"],
              lambda d: d["state"] == "available", f"disk {disk} available")

    first, second = _hour_from_now(7), _hour_from_now(13)
    started = ls.enable_add_on(
        resourceName=disk,
        addOnRequest={"addOnType": "AutoSnapshot",
                      "autoSnapshotAddOnRequest": {"snapshotTimeOfDay": first}},
    )["operations"]
    assert [(o["operationType"], o["resourceName"], o["resourceType"]) for o in started] == [
        ("EnableAddOn", disk, "Disk")
    ], f"EnableAddOn reported operations {started!r}"

    def add_ons():
        return ls.get_disk(diskName=disk)["disk"].get("addOns", [])

    def only(status: str, hour: str):
        return lambda a: [(x["name"], x["status"], x.get("snapshotTimeOfDay")) for x in a] == [
            ("AutoSnapshot", status, hour)
        ]

    _wait_for(ctx, add_ons, only("Enabled", first), f"AutoSnapshot Enabled at {first}")

    ls.enable_add_on(
        resourceName=disk,
        addOnRequest={"addOnType": "AutoSnapshot",
                      "autoSnapshotAddOnRequest": {"snapshotTimeOfDay": second}},
    )
    _wait_for(ctx, add_ons, only("Enabled", second), f"AutoSnapshot moved to {second}")

    snaps = ls.get_auto_snapshots(resourceName=disk)
    assert (snaps["resourceName"], snaps["resourceType"], snaps["autoSnapshots"]) == (
        disk, "Disk", []
    ), f"a new disk reported automatic snapshots {snaps!r}"

    ls.disable_add_on(resourceName=disk, addOnType="AutoSnapshot")
    _wait_for(ctx, add_ons, only("Disabled", second), f"AutoSnapshot Disabled keeping {second}")

    deleted = ls.delete_disk(diskName=disk, forceDeleteAddOns=True)["operations"]
    assert "DeleteDisk" in {o["operationType"] for o in deleted}, (
        f"a forced DeleteDisk reported operations {deleted!r}"
    )

    _wait_for(ctx, lambda: _disk_state(ls, disk), lambda st: st is None, f"{disk} gone")
    gone = _refusal(lambda: ls.get_disk(diskName=disk))
    assert gone == ("NotFoundException", f"The Disk does not exist: {disk}"), (
        f"GetDisk on the deleted disk answered {gone!r}"
    )
    code, msg = _refusal(lambda: ls.get_auto_snapshots(resourceName=disk))
    head = (
        f"Requested resource not found: {{{disk}}} (Service: Lightsail; Status Code: 400; "
        "Error Code: InvalidInputException; Request ID: "
    )
    assert code == "InvalidInputException" and msg.startswith(head) and msg.endswith(_SDK_TAIL), (
        f"GetAutoSnapshots on the deleted disk answered {(code, msg)!r}"
    )


def _disk_state(ls, name: str):
    """The disk's state, or None once GetDisk answers NotFoundException."""
    try:
        return ls.get_disk(diskName=name)["disk"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
