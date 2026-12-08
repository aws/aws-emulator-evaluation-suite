"""instance-auto-snapshot-add-on-enable-and-disable."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-auto-snapshot-add-on-enable-and-disable"
GROUP = "auto-snapshots"
SERVICES = ["lightsail"]


def _delete_instance(ls, name: str):
    def run_delete() -> None:
        try:
            ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_delete


def _settle(ctx, observe, wanted, name: str):
    """Observe until ``wanted`` accepts the value, failing with the last one when time runs out."""
    end = time.monotonic() + max(60.0, min(600.0, ctx.time_left() - 120.0))
    while True:
        value = observe()
        if wanted(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{name}: still {value!r}")
        time.sleep(2)


def _instance_state(ls, name: str):
    """The instance's state name, or None once GetInstance answers NotFoundException."""
    try:
        return ls.get_instance(instanceName=name)["instance"]["state"]["name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _smallest_linux_bundle(ls) -> str:
    bundles = [
        b for b in ls.get_bundles()["bundles"]
        if b.get("isActive") and "LINUX_UNIX" in b.get("supportedPlatforms", [])
        and not b.get("supportedAppCategories")
    ]
    assert bundles, "GetBundles offered no active Linux bundle"
    return min(bundles, key=lambda b: (b["price"], b["ramSizeInGb"]))["bundleId"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance's AutoSnapshot add-on is listed Enabled at the requested daily hour, its automatic
    snapshot listing names it as an Instance, and disabling leaves the add-on Disabled at that hour.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-ls-inst-")
    zones = sorted(
        z["zoneName"]
        for r in ls.get_regions(includeAvailabilityZones=True)["regions"]
        for z in r.get("availabilityZones", []) if z.get("state") == "available"
    )
    assert zones, "GetRegions listed no available Availability Zone"

    ls.create_instances(
        instanceNames=[name], availabilityZone=zones[0], blueprintId="amazon_linux_2023",
        bundleId=_smallest_linux_bundle(ls), tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_delete_instance(ls, name))
    _settle(ctx, lambda: _instance_state(ls, name), lambda st: st == "running", "instance running")
    # Nothing on the instance is reachable from the internet.
    ls.put_instance_public_ports(instanceName=name, portInfos=[])

    hour = f"{(datetime.now(timezone.utc).hour + 10) % 24:02d}:00"
    ops = ls.enable_add_on(
        resourceName=name,
        addOnRequest={"addOnType": "AutoSnapshot",
                      "autoSnapshotAddOnRequest": {"snapshotTimeOfDay": hour}},
    )["operations"]
    assert [(o["operationType"], o["resourceName"], o["resourceType"]) for o in ops] == [
        ("EnableAddOn", name, "Instance")
    ], f"EnableAddOn on the instance reported {ops!r}"

    def add_ons():
        listed = ls.get_instance(instanceName=name)["instance"].get("addOns", [])
        return [(a["name"], a["status"], a.get("snapshotTimeOfDay")) for a in listed]

    _settle(ctx, add_ons, lambda a: a == [("AutoSnapshot", "Enabled", hour)],
            f"add-on Enabled at {hour}")

    listing = ls.get_auto_snapshots(resourceName=name)
    assert (listing["resourceName"], listing["resourceType"], listing["autoSnapshots"]) == (
        name, "Instance", []
    ), f"GetAutoSnapshots on a new instance answered {listing!r}"

    off = ls.disable_add_on(resourceName=name, addOnType="AutoSnapshot")["operations"]
    assert [(o["operationType"], o["resourceType"]) for o in off] == [("DisableAddOn", "Instance")], (
        f"DisableAddOn on the instance reported {off!r}"
    )
    _settle(ctx, add_ons, lambda a: a == [("AutoSnapshot", "Disabled", hour)],
            f"add-on Disabled keeping {hour}")

    ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    _settle(ctx, lambda: _instance_state(ls, name), lambda st: st is None, "instance deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
