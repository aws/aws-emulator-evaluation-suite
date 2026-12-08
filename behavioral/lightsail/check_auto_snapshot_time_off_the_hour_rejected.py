"""auto-snapshot-time-off-the-hour-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-snapshot-time-off-the-hour-rejected"
GROUP = "auto-snapshots"
SERVICES = ["lightsail"]

_FORMAT_REFUSAL = (
    "AutoSnapshotAddOn: snapshotTimeOfDay should be in HH:00 format. (Service: Lightsail; "
    "Status Code: 400; Error Code: InvalidInputException; Request ID: "
)


def _refused(call) -> tuple[str, str]:
    """Run ``call`` expecting a refusal and return its (code, message); a success fails."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _remove_disk(ls, name: str):
    def go() -> None:
        try:
            ls.delete_disk(diskName=name, forceDeleteAddOns=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return go


def _first_zone(ls) -> str:
    """The first available zone Lightsail lists for the client's Region."""
    listed = ls.get_regions(includeAvailabilityZones=True)["regions"]
    names = sorted(
        z["zoneName"] for r in listed for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert names, f"no available Availability Zone in {listed!r}"
    return names[0]


def _until(ctx, fetch, ok, label: str):
    """Poll ``fetch`` until ``ok`` accepts it, bounded by the check's remaining time."""
    stop = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 90.0))
    while True:
        seen = fetch()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {label}; last saw {seen!r}")
        time.sleep(2)


def _schedule(ls, disk: str, when: str):
    return ls.enable_add_on(
        resourceName=disk,
        addOnRequest={"addOnType": "AutoSnapshot",
                      "autoSnapshotAddOnRequest": {"snapshotTimeOfDay": when}},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An automatic snapshot time that is not on the hour is refused and leaves the add-on at its
    earlier hour, while the whole-hour neighbour is accepted and replaces it.
    """
    ls = ctx.client("lightsail")
    disk = ctx.unique_name("sim2real-behav-ls-offhour-")
    ls.create_disk(
        diskName=disk, availabilityZone=_first_zone(ls), sizeInGb=8,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_remove_disk(ls, disk))
    _until(ctx, lambda: ls.get_disk(diskName=disk)["disk"]["state"],
           lambda st: st == "available", "the disk to become available")

    hour = (datetime.now(timezone.utc).hour + 9) % 24
    kept, neighbour = f"{hour:02d}:00", f"{(hour + 1) % 24:02d}:00"

    def schedule():
        add_ons = ls.get_disk(diskName=disk)["disk"].get("addOns", [])
        return [(a["name"], a["status"], a.get("snapshotTimeOfDay")) for a in add_ons]

    _schedule(ls, disk, kept)
    _until(ctx, schedule, lambda s: s == [("AutoSnapshot", "Enabled", kept)],
           f"the add-on Enabled at {kept}")

    code, message = _refused(lambda: _schedule(ls, disk, f"{hour:02d}:30"))
    assert code == "InvalidInputException", f"a half-hour time was refused with {code!r}"
    assert message.startswith(_FORMAT_REFUSAL) and message.endswith("; Proxy: null)"), (
        f"a half-hour time was refused with message {message!r}"
    )
    assert schedule() == [("AutoSnapshot", "Enabled", kept)], (
        f"the refused time changed the add-on to {schedule()!r}"
    )

    _schedule(ls, disk, neighbour)
    _until(ctx, schedule, lambda s: s == [("AutoSnapshot", "Enabled", neighbour)],
           f"the whole-hour neighbour {neighbour} to take effect")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
