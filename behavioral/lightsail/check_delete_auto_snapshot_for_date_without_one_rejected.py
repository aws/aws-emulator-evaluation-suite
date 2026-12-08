"""delete-auto-snapshot-for-date-without-one-rejected."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-auto-snapshot-for-date-without-one-rejected"
GROUP = "auto-snapshots"
SERVICES = ["lightsail"]


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` raises as (code, message); an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _cleanup_disk(ls, name: str):
    def delete() -> None:
        try:
            ls.delete_disk(diskName=name, forceDeleteAddOns=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return delete


def _poll(ctx, read, accept, describe: str):
    """Read until ``accept`` holds, within the time the check has left."""
    limit = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 90.0))
    while True:
        got = read()
        if accept(got):
            return got
        if time.monotonic() > limit:
            raise AssertionError(f"{describe} did not happen; last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAutoSnapshot naming a disk that does not exist is refused as a missing resource, and
    for a date the disk holds no automatic snapshot of as a missing snapshot, leaving the disk's
    snapshot listing and its Enabled add-on unchanged.
    """
    ls = ctx.client("lightsail")
    disk = ctx.unique_name("sim2real-behav-ls-nosnap-")
    zones = sorted(
        z["zoneName"]
        for r in ls.get_regions(includeAvailabilityZones=True)["regions"]
        for z in r.get("availabilityZones", []) if z.get("state") == "available"
    )
    assert zones, "GetRegions listed no available Availability Zone"
    ls.create_disk(
        diskName=disk, availabilityZone=zones[0], sizeInGb=8,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_disk(ls, disk))
    _poll(ctx, lambda: ls.get_disk(diskName=disk)["disk"]["state"],
          lambda st: st == "available", "the disk becoming available")

    # The day before the disk existed: no automatic snapshot of it can carry that date.
    before = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")

    # A disk name that was never created: refused before any date is considered.
    absent = ctx.unique_name("sim2real-behav-ls-absent-")
    code, message = _code_and_message(
        lambda: ls.delete_auto_snapshot(resourceName=absent, date=before)
    )
    absent_head = (
        f"Requested resource not found: {{{absent}}} (Service: Lightsail; Status Code: 400; "
        "Error Code: InvalidInputException; Request ID: "
    )
    assert code == "InvalidInputException", f"deleting for an absent disk was refused with {code!r}"
    assert message.startswith(absent_head) and message.endswith("; Proxy: null)"), (
        f"deleting for an absent disk was refused with message {message!r}"
    )

    ls.enable_add_on(resourceName=disk, addOnRequest={"addOnType": "AutoSnapshot"})

    def statuses():
        return [(a["name"], a["status"]) for a in ls.get_disk(diskName=disk)["disk"].get("addOns", [])]

    _poll(ctx, statuses, lambda s: s == [("AutoSnapshot", "Enabled")], "the add-on enabling")

    listing = ls.get_auto_snapshots(resourceName=disk)
    assert (listing["resourceType"], listing["autoSnapshots"]) == ("Disk", []), (
        f"a disk created moments ago listed automatic snapshots {listing!r}"
    )

    code, message = _code_and_message(
        lambda: ls.delete_auto_snapshot(resourceName=disk, date=before)
    )
    expected_head = (
        f"The autoSnapshot is not available for {disk} in {before}. (Service: Lightsail; "
        "Status Code: 400; Error Code: InvalidInputException; Request ID: "
    )
    assert code == "InvalidInputException", f"deleting a missing snapshot was refused with {code!r}"
    assert message.startswith(expected_head) and message.endswith("; Proxy: null)"), (
        f"deleting a missing snapshot was refused with message {message!r}"
    )

    after = ls.get_auto_snapshots(resourceName=disk)
    assert (after["resourceName"], after["autoSnapshots"]) == (disk, []), (
        f"after the refused delete the listing read {after!r}"
    )
    assert statuses() == [("AutoSnapshot", "Enabled")], (
        f"after the refused delete the add-ons read {statuses()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
