"""deleted-fleet-drops-from-attributes-and-mutations-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-fleet-drops-from-attributes-and-mutations-rejected"
GROUP = "fleets"
SERVICES = ["gamelift"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _described(gl, *fleet_ids: str) -> dict:
    return {f["FleetId"]: f for f in gl.describe_fleet_attributes(FleetIds=list(fleet_ids))["FleetAttributes"]}


def _until_gone(gl, fleet_id: str, budget_s: float) -> None:
    """Poll DescribeFleetAttributes until the deleted fleet is no longer in its answer."""
    deadline = time.monotonic() + budget_s
    while True:
        if fleet_id not in _described(gl, fleet_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet still described {budget_s:.0f}s after DeleteFleet")
        time.sleep(2)


def _delete_and_wait(gl, fleet_id: str, budget_s: float) -> None:
    gl.delete_fleet(FleetId=fleet_id)
    _until_gone(gl, fleet_id, budget_s)


def _description_becomes(gl, fleet_id: str, text: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _described(gl, fleet_id)[fleet_id].get("Description")
        if seen == text:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"Description reads {seen!r}, not the updated {text!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call on the deleted fleet succeeded: {got!r}")


def _listed(gl, fleet_id: str) -> bool:
    return any(fleet_id in page["FleetIds"] for page in gl.get_paginator("list_fleets").paginate())


def _listing_shows(gl, fleet_id: str, present: bool, budget_s: float) -> None:
    """Poll ListFleets until it does (or no longer does) name the fleet."""
    deadline = time.monotonic() + budget_s
    while True:
        if _listed(gl, fleet_id) == present:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListFleets presence of the fleet is not {present} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteFleet completes, DescribeFleetAttributes and ListFleets omit the fleet without an error,
    while updating it, deleting it again or reading its locations, each of which worked before the
    delete, fails with NotFoundException.
    """
    gl = ctx.client("gamelift")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(180.0, left / 4))
    marker = [{"Key": "sim2real", "Value": CHECK}]

    site = ctx.unique_name("custom-sim2real-flgone-")
    gl.create_location(LocationName=site, Tags=marker)
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=site), "NotFoundException"))

    doomed = gl.create_fleet(
        Name=ctx.unique_name("sim2real-flgone-"),
        ComputeType="ANYWHERE",
        Locations=[{"Location": site}],
        Tags=marker,
    )["FleetAttributes"]["FleetId"]
    ctx.on_cleanup(_teardown(lambda f=doomed: _delete_and_wait(gl, f, wait_s), "NotFoundException"))
    assert re.fullmatch(r"fleet-[0-9a-f-]{36}", doomed), f"FleetId shape: {doomed!r}"

    deadline = time.monotonic() + wait_s
    while True:
        if _described(gl, doomed).get(doomed, {}).get("Status") == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the fleet did not reach ACTIVE within {wait_s:.0f}s")
        time.sleep(2)
    _listing_shows(gl, doomed, True, wait_s)
    gl.update_fleet_attributes(FleetId=doomed, Description="sim2real before delete")
    _description_becomes(gl, doomed, "sim2real before delete", wait_s)
    located = gl.describe_fleet_location_attributes(FleetId=doomed)["LocationAttributes"]
    assert [la["LocationState"]["Location"] for la in located] == [site], (
        f"the live fleet's locations read {located!r}"
    )

    gl.delete_fleet(FleetId=doomed)
    _until_gone(gl, doomed, wait_s)

    alone = gl.describe_fleet_attributes(FleetIds=[doomed])["FleetAttributes"]
    assert alone == [], f"DescribeFleetAttributes on the deleted fleet returned {alone!r}, expected []"
    _listing_shows(gl, doomed, False, wait_s)

    refusals = {
        "UpdateFleetAttributes": _refusal(
            lambda: gl.update_fleet_attributes(FleetId=doomed, Description="sim2real after delete")
        ),
        "DeleteFleet": _refusal(lambda: gl.delete_fleet(FleetId=doomed)),
        "DescribeFleetLocationAttributes": _refusal(
            lambda: gl.describe_fleet_location_attributes(FleetId=doomed)
        ),
    }
    expected = {
        "UpdateFleetAttributes": ("NotFoundException", f"Fleet {doomed} does not exist"),
        "DeleteFleet": ("NotFoundException", f"Unable to find fleet '{doomed}'."),
        "DescribeFleetLocationAttributes": ("NotFoundException", f"Fleet {doomed} is not found"),
    }
    assert refusals == expected, f"calls on the deleted fleet answered {refusals!r}, expected {expected!r}"

    still = gl.describe_fleet_attributes(FleetIds=[doomed])["FleetAttributes"]
    assert still == [], f"the refused update brought the fleet back: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
