"""update-fleet-attributes-persists-anywhere-fleet-settings."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-fleet-attributes-persists-anywhere-fleet-settings"
GROUP = "state"
SERVICES = ["gamelift"]

_FLEET_ID = re.compile(r"^fleet-[a-zA-Z0-9-]+$")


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


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(15.0, min(cap, (left if left is not None else cap) - 60.0))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _attributes(gl, fleet_id: str) -> list:
    return gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"]


def _delete_fleet_and_wait(gl, fleet_id: str, budget_s: float) -> None:
    gl.delete_fleet(FleetId=fleet_id)
    _poll(lambda: _attributes(gl, fleet_id), lambda a: a == [], budget_s, f"fleet {fleet_id} gone")


def _view(attrs: dict) -> dict:
    return {
        "Name": attrs.get("Name"),
        "Description": attrs.get("Description"),
        "NewGameSessionProtectionPolicy": attrs.get("NewGameSessionProtectionPolicy"),
        "ResourceCreationLimitPolicy": attrs.get("ResourceCreationLimitPolicy"),
        "MetricGroups": attrs.get("MetricGroups"),
        "AnywhereConfiguration": attrs.get("AnywhereConfiguration"),
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateFleetAttributes on an Anywhere fleet returns its FleetId and FleetArn, and every setting it
    sends reads back from DescribeFleetAttributes; a later Description-only update keeps the rest.
    """
    gl = ctx.client("gamelift")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    location = ctx.unique_name("custom-sim2real-upd-")
    gl.create_location(LocationName=location, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=location), "NotFoundException"))

    fleet = gl.create_fleet(
        Name=ctx.unique_name("sim2real-fleet-"),
        Description="sim2real fleet before update",
        ComputeType="ANYWHERE",
        AnywhereConfiguration={"Cost": "0.40"},
        Locations=[{"Location": location}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FleetAttributes"]
    fleet_id = fleet["FleetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_fleet_and_wait(gl, fleet_id, 180.0), "NotFoundException"))
    assert _FLEET_ID.match(fleet_id), f"CreateFleet returned a FleetId of unexpected shape: {fleet_id!r}"
    fleet_arn = fleet["FleetArn"]
    assert fleet_arn == f"arn:{partition}:gamelift:{ctx.region}:{ctx.account}:fleet/{fleet_id}", (
        f"FleetArn {fleet_arn!r} does not name fleet {fleet_id!r} in this account and Region"
    )

    _poll(lambda: _attributes(gl, fleet_id)[0], lambda a: a["Status"] == "ACTIVE",
          _wait_s(ctx, 180.0), "fleet ACTIVE")

    new_name = ctx.unique_name("sim2real-renamed-")
    metric_group = ctx.unique_name("sim2real-mg-")
    wanted = {
        "Name": new_name,
        "Description": "sim2real fleet after update",
        "NewGameSessionProtectionPolicy": "FullProtection",
        "ResourceCreationLimitPolicy": {"NewGameSessionsPerCreator": 3, "PolicyPeriodInMinutes": 15},
        "MetricGroups": [metric_group],
        "AnywhereConfiguration": {"Cost": "1.75"},
    }
    answer = gl.update_fleet_attributes(FleetId=fleet_id, **wanted)
    ids = (answer.get("FleetId"), answer.get("FleetArn"))
    assert ids == (fleet_id, fleet_arn), f"UpdateFleetAttributes returned ids {ids!r}"

    after = _poll(lambda: _view(_attributes(gl, fleet_id)[0]), lambda v: v == wanted,
                  _wait_s(ctx, 60.0), "updated attributes visible")
    assert after == wanted, f"DescribeFleetAttributes read {after!r}, expected {wanted!r}"

    by_arn = gl.update_fleet_attributes(FleetId=fleet_arn, Description="sim2real description only")
    assert (by_arn["FleetId"], by_arn["FleetArn"]) == (fleet_id, fleet_arn), (
        f"an update addressed by ARN returned {(by_arn['FleetId'], by_arn['FleetArn'])!r}"
    )
    kept = dict(wanted, Description="sim2real description only")
    final = _poll(lambda: _view(_attributes(gl, fleet_id)[0]), lambda v: v == kept,
                  _wait_s(ctx, 60.0), "description-only update visible")
    assert final == kept, f"after a Description-only update the fleet read {final!r}, expected {kept!r}"

    attrs = _attributes(gl, fleet_id)[0]
    assert (attrs["ComputeType"], attrs["Status"]) == ("ANYWHERE", "ACTIVE"), (
        f"the updated fleet reads ComputeType/Status {(attrs['ComputeType'], attrs['Status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
