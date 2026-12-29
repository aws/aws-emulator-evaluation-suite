"""create-fleet-anywhere-settings-read-back-by-describe-fleet-attributes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-anywhere-settings-read-back-by-describe-fleet-attributes"
GROUP = "state"
SERVICES = ["gamelift"]

_ID_SHAPE = re.compile(r"^fleet-[a-zA-Z0-9-]+$")
_SETTINGS = (
    "Name",
    "Description",
    "ComputeType",
    "MetricGroups",
    "AnywhereConfiguration",
)
_FLEET_GONE_S = 180.0


def _teardown(undo, *not_found: str):
    """Run ``undo``; a refusal other than the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 45.0))


def _create_refused(ctx, gl, gone_s: float, **request):
    """The (code, message) CreateFleet is refused with; a fleet it makes instead is deleted, then raises."""
    try:
        made = gl.create_fleet(**request)["FleetAttributes"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda f=made["FleetId"]: _remove_fleet(gl, f, gone_s))
    raise AssertionError(f"expected CreateFleet to be refused, it made fleet {made['FleetId']!r}")


def _fleets_named(ctx, gl, name: str) -> list:
    """Ids of every fleet in the Region named ``name``, paged to the last token."""
    ids, token = [], None
    while (ctx.time_left() or 600.0) > 30.0:
        page = gl.describe_fleet_attributes(**({"NextToken": token} if token else {}))
        ids.extend(a["FleetId"] for a in page["FleetAttributes"] if a.get("Name") == name)
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("DescribeFleetAttributes still paging when the check ran out of time")


def _wait_for(read, ok, budget_s: float, label: str):
    """Read until ``ok`` holds, sleeping at most 2 s between reads; raise at the deadline."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {seen!r}")
        time.sleep(2.0)


def _fleets(gl, fleet: str) -> list:
    return gl.describe_fleet_attributes(FleetIds=[fleet])["FleetAttributes"]


def _remove_fleet(gl, fleet_id: str, budget_s: float) -> None:
    gl.delete_fleet(FleetId=fleet_id)
    _wait_for(lambda: _fleets(gl, fleet_id), lambda rows: rows == [], budget_s, "fleet deleted")


def _settings(attrs: dict) -> dict:
    return {k: attrs.get(k) for k in _SETTINGS}


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses an Anywhere fleet with a protection or resource creation limit policy;
    without them, every setting sent reads back from DescribeFleetAttributes by id and by ARN, with
    the custom location, the tag and the default NoProtection policy.
    """
    gl = ctx.client("gamelift")

    location = ctx.unique_name("custom-sim2real-cf-")
    gl.create_location(LocationName=location, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=location), "NotFoundException"))

    wanted = {
        "Name": ctx.unique_name("sim2real-cf-fleet-"),
        "Description": "anywhere fleet created with every optional setting",
        "ComputeType": "ANYWHERE",
        "MetricGroups": [ctx.unique_name("sim2real-cf-mg-")],
        "AnywhereConfiguration": {"Cost": "3.25"},
    }
    request = dict(wanted, Locations=[{"Location": location}], Tags=[{"Key": "sim2real", "Value": CHECK}])

    managed_only = [
        ({"NewGameSessionProtectionPolicy": "FullProtection"},
         "The field 'NewGameSessionProtectionPolicy' must be blank."),
        ({"ResourceCreationLimitPolicy": {"NewGameSessionsPerCreator": 4, "PolicyPeriodInMinutes": 20}},
         "The field 'ResourceCreationLimitPolicy' must be null."),
    ]
    for extra, message in managed_only:
        got = _create_refused(ctx, gl, _FLEET_GONE_S, **extra, **request)
        assert got == ("InvalidRequestException", message), (
            f"CreateFleet of an Anywhere fleet with {sorted(extra)!r} answered {got!r}"
        )
    stray = _fleets_named(ctx, gl, wanted["Name"])
    assert stray == [], f"the refused CreateFleet calls left fleets {stray!r} under its name"

    created = gl.create_fleet(**request)["FleetAttributes"]
    fleet_id = created["FleetId"]
    ctx.on_cleanup(_teardown(lambda: _remove_fleet(gl, fleet_id, _FLEET_GONE_S), "NotFoundException"))
    assert _ID_SHAPE.match(fleet_id), f"CreateFleet answered a FleetId shaped {fleet_id!r}"
    fleet_arn = created["FleetArn"]
    assert fleet_arn.startswith("arn:") and fleet_arn.endswith(
        f":gamelift:{ctx.region}:{ctx.account}:fleet/{fleet_id}"
    ), f"FleetArn {fleet_arn!r} does not name the new fleet in this account and Region"
    assert _settings(created) == wanted, f"CreateFleet answered {_settings(created)!r}, sent {wanted!r}"

    active = _wait_for(
        lambda: _fleets(gl, fleet_id)[0], lambda a: a["Status"] == "ACTIVE",
        _budget(ctx, 180.0), "fleet ACTIVE",
    )
    assert _settings(active) == wanted, (
        f"DescribeFleetAttributes by id read {_settings(active)!r}, CreateFleet sent {wanted!r}"
    )
    policy = active.get("NewGameSessionProtectionPolicy")
    assert policy == "NoProtection", f"an Anywhere fleet created without a policy reads {policy!r}"
    by_arn = _fleets(gl, fleet_arn)
    assert [(a["FleetId"], _settings(a)) for a in by_arn] == [(fleet_id, wanted)], (
        f"DescribeFleetAttributes by ARN read {[(a['FleetId'], _settings(a)) for a in by_arn]!r}"
    )

    placed = _wait_for(lambda: gl.describe_fleet_location_attributes(FleetId=fleet_id)["LocationAttributes"],
                       lambda rows: len(rows) > 0, 60.0, "fleet location listed")
    names = sorted(row["LocationState"]["Location"] for row in placed)
    assert names == [location], f"the fleet's locations read {names!r}, expected only {location!r}"

    tag_view = _wait_for(lambda: gl.list_tags_for_resource(ResourceARN=fleet_arn)["Tags"],
                         lambda tags_now: len(tags_now) > 0, 60.0, "fleet tags listed")
    assert {"Key": "sim2real", "Value": CHECK} in tag_view, f"the fleet carries tags {tag_view!r}"

    _remove_fleet(gl, fleet_id, _FLEET_GONE_S)
    assert _fleets_named(ctx, gl, wanted["Name"]) == [], "the deleted fleet still describes under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
