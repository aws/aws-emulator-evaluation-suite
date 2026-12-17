"""list-spaces-entry-agrees-with-get-space."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-spaces-entry-agrees-with-get-space'
GROUP = 'listing'
SERVICES = ['opensearchmemory']

_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")
_SUMMARY_MEMBERS = ("arn", "createdAt", "name", "spaceId", "status")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _status_after_transition(ctx, osm, space_id: str, budget_s: float = 900.0) -> str:
    """GetSpace's status once the space is past CREATING and UPDATING."""
    deadline = time.monotonic() + min(budget_s, max(_left(ctx, budget_s) - 120.0, 30.0))
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status not in ("CREATING", "UPDATING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {status!r} when the wait ran out")
        time.sleep(2)


def _delete_when_possible(ctx, osm, space_id: str) -> None:
    """DeleteSpace once the space accepts it; return when GetSpace no longer finds it."""
    try:
        if _status_after_transition(ctx, osm, space_id, budget_s=600.0) != "DELETING":
            osm.delete_space(spaceId=space_id)
        deadline = time.monotonic() + 600
        while osm.get_space(spaceId=space_id)["status"] in ("DELETING", "DELETED"):
            if time.monotonic() > deadline:
                raise AssertionError("space still deleting after 600s")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    raise AssertionError("the space left DELETING without being removed")


def _entry(osm, space_id: str) -> dict | None:
    """The ListSpaces entry for ``space_id``, read across every page."""
    for page in osm.get_paginator("list_spaces").paginate(PaginationConfig={"PageSize": 50}):
        for s in page["spaces"]:
            if s["spaceId"] == space_id:
                return s
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListSpaces entry for a space agrees with GetSpace on its id, ARN, name, status and
    creation time, so a caller can act on a listed space without re-reading it.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-osm-list-")

    created = osm.create_space(
        name=name, memoryExpiryDays=30, tags=[{"key": "sim2real", "value": CHECK}]
    )
    space_id = created["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_when_possible(ctx, osm, sid))
    assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"

    settled = _status_after_transition(ctx, osm, space_id)
    assert settled == "ACTIVE", f"the new space settled on {settled!r}, expected 'ACTIVE'"
    got = osm.get_space(spaceId=space_id)
    assert got["name"] == name and got["createdAt"] == created["createdAt"], (
        f"GetSpace answered name {got['name']!r}, createdAt {got['createdAt']!r}; "
        f"the create answered {name!r}, {created['createdAt']!r}"
    )

    deadline = time.monotonic() + 120
    while True:
        listed = _entry(osm, space_id)
        if listed is not None and listed["status"] == got["status"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListSpaces entry for the ACTIVE space is {listed!r}")
        time.sleep(2)

    for member in _SUMMARY_MEMBERS:
        assert listed[member] == got[member], (
            f"ListSpaces has {member}={listed[member]!r}, GetSpace {got[member]!r}"
        )
    assert listed["arn"] == created["arn"], (
        f"ListSpaces lists ARN {listed['arn']!r}, the create returned {created['arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
