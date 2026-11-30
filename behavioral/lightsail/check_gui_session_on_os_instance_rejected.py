"""gui-session-on-os-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gui-session-on-os-instance-rejected"
GROUP = "gui-session"
SERVICES = ["lightsail"]

_BLUEPRINT = "amazon_linux_2023"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _first_zone(ls, region: str) -> str:
    regions = ls.get_regions(includeAvailabilityZones=True)["regions"]
    zones = sorted(
        z["zoneName"]
        for r in regions
        if r["name"] == region
        for z in r.get("availabilityZones", [])
        if z.get("state") == "available"
    )
    assert zones, f"GetRegions listed no available zone for {region!r}"
    return zones[0]


def _cheapest_linux_bundle(ls) -> str:
    bundles = [
        b
        for b in ls.get_bundles()["bundles"]
        if b.get("isActive") and "LINUX_UNIX" in b.get("supportedPlatforms", [])
    ]
    assert bundles, "GetBundles listed no active LINUX_UNIX bundle"
    return min(bundles, key=lambda b: (b["price"], b["bundleId"]))["bundleId"]


def _settled(ls, name: str) -> None:
    """Wait until the instance leaves pending, since a transitioning instance cannot be deleted."""
    deadline = time.monotonic() + 300
    while True:
        try:
            state = ls.get_instance(instanceName=name)["instance"]["state"]["name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state in ("running", "stopped"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after 300 s")
        time.sleep(2)


def _remove_instance(ls, name: str) -> None:
    """Delete the instance and wait until a read no longer finds it."""
    _settled(ls, name)
    try:
        ls.delete_instance(instanceName=name, forceDeleteAddOns=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + 180
    while True:
        try:
            ls.get_instance(instanceName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("instance still readable 180 s after DeleteInstance")
        time.sleep(2)


def _templated(got: tuple[str, str], name: str) -> tuple[str, str]:
    """The refusal with this run's resource name replaced by ``<name>``, so the template is exact."""
    code, message = got
    return code, message.replace(name, "<name>")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GUI session calls refuse an existing OS-blueprint instance as not a research resource,
    and once the instance is deleted refuse its name as not found.
    """
    ls = ctx.client("lightsail")
    active = {b["blueprintId"] for b in ls.get_blueprints()["blueprints"] if b.get("isActive")}
    assert _BLUEPRINT in active, f"blueprint {_BLUEPRINT!r} is not listed as active"
    name = ctx.unique_name("sim2real-behav-gui-os-")
    ls.create_instances(
        instanceNames=[name],
        availabilityZone=_first_zone(ls, ctx.region),
        blueprintId=_BLUEPRINT,
        bundleId=_cheapest_linux_bundle(ls),
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_instance(ls, n))

    seen = ls.get_instance(instanceName=name)["instance"]
    assert seen["name"] == name and seen["blueprintId"] == _BLUEPRINT, (
        f"GetInstance returned name match {seen['name'] == name}, blueprint {seen['blueprintId']!r}"
    )

    not_research = ("InvalidInputException", "<name> isn't a Lightsail for Research resource.")
    for label, call in (
        ("StartGUISession", lambda: ls.start_gui_session(resourceName=name)),
        ("StopGUISession", lambda: ls.stop_gui_session(resourceName=name)),
        ("CreateGUISessionAccessDetails",
         lambda: ls.create_gui_session_access_details(resourceName=name)),
    ):
        got = _templated(_refusal(call), name)
        assert got == not_research, f"{label} on an OS instance answered {got!r}"

    _remove_instance(ls, name)
    got = _templated(_refusal(lambda: ls.get_instance(instanceName=name)), name)
    assert got == ("NotFoundException", "The Instance does not exist: <name>"), (
        f"GetInstance after the delete answered {got!r}"
    )
    got = _refusal(lambda: ls.start_gui_session(resourceName=name))
    assert got == ("InvalidInputException", "Requested resource not found."), (
        f"StartGUISession on the deleted instance answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
