"""fleet-event-log-records-each-added-location."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fleet-event-log-records-each-added-location"
GROUP = "fleet-events"
SERVICES = ["gamelift"]

_FLEET_ID = re.compile(r"^fleet-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_EVENT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _all_events(gl, fleet_id: str, **kwargs) -> list[dict]:
    """Every event of the fleet, following NextToken to the end."""
    events: list[dict] = []
    token = None
    for _ in range(50):
        req = dict(FleetId=fleet_id, **kwargs)
        if token:
            req["NextToken"] = token
        page = gl.describe_fleet_events(**req)
        events.extend(page["Events"])
        token = page.get("NextToken")
        if not token:
            return events
    raise AssertionError(f"DescribeFleetEvents still paging after 50 pages for {fleet_id}")


def _wait_for_codes(ctx, gl, fleet_id: str, wanted: dict) -> list[dict]:
    """Poll the event log until each (code, name) pair in ``wanted`` appears in a message."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 90))
    while True:
        events = _all_events(gl, fleet_id)
        missing = [
            (code, name) for code, name in wanted.items()
            if not any(e["EventCode"] == code and name in e["Message"] for e in events)
        ]
        if not missing:
            return events
        if time.monotonic() > deadline:
            got = sorted((e["EventCode"], e["Message"]) for e in events)
            raise AssertionError(f"fleet events never showed {missing!r}; log was {got!r}")
        time.sleep(2)


def _delete_fleet_and_wait(ctx, gl, fleet_id: str) -> None:
    """Delete the fleet and wait until it no longer describes, so its locations can go."""
    try:
        gl.delete_fleet(FleetId=fleet_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 30))
    while True:
        attrs = gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"]
        if not attrs or attrs[0]["Status"] == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"fleet still {attrs[0]['Status']!r} after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Anywhere fleet's event log records its creation and one LOCATION_CREATED per custom
    location, including one added later, keeps earlier events, pages to the same set and is
    empty for a window that ends before the fleet existed.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_DescribeFleetEvents.html
    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_CreateFleetLocations.html
    """
    gl = ctx.client("gamelift")
    first_loc = "custom-" + ctx.unique_name("sim2real-evloc-a-")
    second_loc = "custom-" + ctx.unique_name("sim2real-evloc-b-")
    fleet_name = ctx.unique_name("sim2real-evfleet-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    for loc in (first_loc, second_loc):
        made = gl.create_location(LocationName=loc, Tags=tag)["Location"]
        ctx.on_cleanup(_teardown(lambda n=loc: gl.delete_location(LocationName=n),
                                 "NotFoundException"))
        assert made["LocationName"] == loc, f"CreateLocation echoed {made['LocationName']!r}"
        assert made["LocationArn"].endswith(f":location/{loc}"), (
            f"LocationArn {made['LocationArn']!r} does not end in location/{loc}"
        )

    attrs = gl.create_fleet(
        Name=fleet_name, ComputeType="ANYWHERE", Locations=[{"Location": first_loc}], Tags=tag,
    )["FleetAttributes"]
    fleet_id = attrs["FleetId"]
    ctx.on_cleanup(lambda: _delete_fleet_and_wait(ctx, gl, fleet_id))
    assert _FLEET_ID.match(fleet_id), f"FleetId {fleet_id!r} is not a fleet-<uuid> id"
    assert attrs["FleetArn"] == f"arn:aws:gamelift:{ctx.region}:{ctx.account}:fleet/{fleet_id}", (
        f"FleetArn has shape {attrs['FleetArn'].split(':')[:3]!r}, not this Region's fleet ARN"
    )
    assert attrs["ComputeType"] == "ANYWHERE", f"ComputeType echoed {attrs['ComputeType']!r}"
    created_at = attrs["CreationTime"]

    before = _wait_for_codes(
        ctx, gl, fleet_id, {"FLEET_CREATED": fleet_id, "LOCATION_CREATED": first_loc}
    )
    for e in before:
        assert e["ResourceId"] == fleet_id, (
            f"event {e['EventCode']!r} names ResourceId of shape {e['ResourceId'][:6]!r}, "
            "not the fleet"
        )
        assert _EVENT_ID.match(e["EventId"]), f"EventId {e['EventId']!r} is not a uuid"
        assert isinstance(e["EventTime"], datetime.datetime), (
            f"EventTime is {type(e['EventTime']).__name__}, not a timestamp"
        )
    first_ids = {e["EventId"] for e in before}
    assert len(first_ids) == len(before), f"event ids repeat in {sorted(first_ids)!r}"

    added = gl.create_fleet_locations(FleetId=fleet_id, Locations=[{"Location": second_loc}])
    assert added["FleetId"] == fleet_id, "CreateFleetLocations named a different fleet"
    assert [s["Location"] for s in added["LocationStates"]] == [second_loc], (
        f"CreateFleetLocations reported locations {added['LocationStates']!r}"
    )

    after = _wait_for_codes(ctx, gl, fleet_id, {"LOCATION_CREATED": second_loc})
    after_ids = {e["EventId"] for e in after}
    assert first_ids <= after_ids, (
        f"{len(first_ids - after_ids)} earlier events left the log after a location was added"
    )
    per_loc = {
        loc: sum(1 for e in after if e["EventCode"] == "LOCATION_CREATED" and loc in e["Message"])
        for loc in (first_loc, second_loc)
    }
    assert per_loc == {first_loc: 1, second_loc: 1}, (
        f"LOCATION_CREATED counts per location were {list(per_loc.values())!r}, expected [1, 1]"
    )
    assert sum(1 for e in after if e["EventCode"] == "FLEET_CREATED") == 1, (
        f"FLEET_CREATED appears other than once in {sorted(e['EventCode'] for e in after)!r}"
    )

    first_page = gl.describe_fleet_events(FleetId=fleet_id, Limit=1)
    assert len(first_page["Events"]) == 1, (
        f"a Limit=1 read returned {len(first_page['Events'])} events"
    )
    assert first_page.get("NextToken"), (
        f"a Limit=1 read of a {len(after_ids)}-event log returned no NextToken"
    )
    paged = _all_events(gl, fleet_id, Limit=1)
    assert sorted(e["EventId"] for e in paged) == sorted(after_ids), (
        f"paging by one returned {len(paged)} events, a single read returned {len(after_ids)}"
    )

    window = _all_events(gl, fleet_id, EndTime=created_at - datetime.timedelta(hours=1))
    assert window == [], (
        f"a window ending before the fleet existed returned {[e['EventCode'] for e in window]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
