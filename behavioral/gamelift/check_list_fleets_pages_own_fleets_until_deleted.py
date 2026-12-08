"""list-fleets-pages-own-fleets-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-fleets-pages-own-fleets-until-deleted"
GROUP = "listing"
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


def _pages(gl, page_size: int) -> list[list[str]]:
    """Every ListFleets page, followed by NextToken, each page's FleetIds as returned."""
    pages, token = [], None
    for _ in range(100):
        args = {"Limit": page_size}
        if token:
            args["NextToken"] = token
        resp = gl.list_fleets(**args)
        pages.append(resp.get("FleetIds", []))
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListFleets still returned a NextToken after 100 pages of {page_size}")


def _listed(gl) -> list[str]:
    return [f for page in _pages(gl, 50) for f in page]


def _refusal(call):
    """The (code, message) AWS refuses ``call`` with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(gl, fleet_id: str) -> bool:
    return gl.describe_fleet_attributes(FleetIds=[fleet_id])["FleetAttributes"] == []


def _delete_fleet_and_wait(gl, fleet_id: str, budget_s: float) -> None:
    gl.delete_fleet(FleetId=fleet_id)
    _poll(lambda: _gone(gl, fleet_id), bool, budget_s, f"fleet {fleet_id} gone")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFleets lists each of the caller's new Anywhere fleets exactly once, also when paged one
    id at a time with NextToken, and stops listing a fleet once DeleteFleet has removed it; the
    removed fleet then refuses UpdateFleetAttributes as not found.
    """
    gl = ctx.client("gamelift")

    location = ctx.unique_name("custom-sim2real-lst-")
    gl.create_location(LocationName=location, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_location(LocationName=location), "NotFoundException"))

    fleet_ids = []
    for _ in range(2):
        fleet_id = gl.create_fleet(
            Name=ctx.unique_name("sim2real-fleet-"),
            ComputeType="ANYWHERE",
            Locations=[{"Location": location}],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["FleetAttributes"]["FleetId"]
        ctx.on_cleanup(_teardown(lambda f=fleet_id: _delete_fleet_and_wait(gl, f, 180.0), "NotFoundException"))
        assert _FLEET_ID.match(fleet_id), f"CreateFleet returned a FleetId of unexpected shape: {fleet_id!r}"
        fleet_ids.append(fleet_id)
    kept, dropped = fleet_ids

    listed = _poll(lambda: _listed(gl), lambda ids: set(fleet_ids) <= set(ids),
                   _wait_s(ctx, 60.0), "both new fleets listed")
    counts = {f: listed.count(f) for f in fleet_ids}
    assert counts == {kept: 1, dropped: 1}, f"ListFleets listed the new fleets {counts!r} times"
    assert all(_FLEET_ID.match(f) for f in listed), (
        f"ListFleets returned ids of unexpected shape: {[f for f in listed if not _FLEET_ID.match(f)]!r}"
    )

    single = _pages(gl, 1)
    assert all(len(p) <= 1 for p in single), (
        f"ListFleets with Limit=1 returned pages of sizes {[len(p) for p in single]!r}"
    )
    flat = [f for p in single for f in p]
    assert len(single) >= 2 and all(flat.count(f) == 1 for f in fleet_ids), (
        f"paging ListFleets one id at a time took {len(single)} page(s) and listed the new fleets "
        f"{ {f: flat.count(f) for f in fleet_ids}!r} times"
    )

    _delete_fleet_and_wait(gl, dropped, _wait_s(ctx, 180.0))
    after = _poll(lambda: _listed(gl), lambda ids: dropped not in ids,
                  _wait_s(ctx, 60.0), "deleted fleet unlisted")
    assert kept in after, "ListFleets stopped listing the fleet that was not deleted"

    got = _refusal(lambda: gl.update_fleet_attributes(FleetId=dropped, Name=ctx.unique_name("sim2real-gone-")))
    assert got == ("NotFoundException", f"Fleet {dropped} does not exist"), (
        f"UpdateFleetAttributes on the deleted fleet answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
