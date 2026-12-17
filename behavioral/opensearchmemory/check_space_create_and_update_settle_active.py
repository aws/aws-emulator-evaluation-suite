"""space-create-and-update-settle-active."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'space-create-and-update-settle-active'
GROUP = 'space-lifecycle'
SERVICES = ['opensearchmemory']

_SETTLE_BUDGET_S = 900
_SPACE_ID = re.compile(r"^sp-[a-f0-9]{12}$")


def _within(ctx, want: float) -> float:
    """``want`` seconds, shortened to what the runner still allows."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 30.0))


def _settled(ctx, osm, space_id: str) -> dict:
    """GetSpace once the space reports ACTIVE; FAILED or the deadline raises."""
    deadline = time.monotonic() + _within(ctx, _SETTLE_BUDGET_S)
    while True:
        space = osm.get_space(spaceId=space_id)
        if space["status"] == "ACTIVE":
            return space
        if space["status"] == "FAILED":
            raise AssertionError(f"space went FAILED instead of ACTIVE: {space.get('statusReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"space still {space['status']!r} when the wait ran out")
        time.sleep(2)


def _discard(ctx, osm, space_id: str):
    """Teardown: wait out a pending change, delete, and wait until GetSpace no longer finds it."""

    def undo() -> None:
        deadline = time.monotonic() + _within(ctx, 600)
        try:
            while osm.get_space(spaceId=space_id)["status"] in ("CREATING", "UPDATING"):
                if time.monotonic() > deadline:
                    raise AssertionError("space never left CREATING/UPDATING, so it was not deleted")
                time.sleep(2)
            osm.delete_space(spaceId=space_id)
            while True:
                osm.get_space(spaceId=space_id)
                if time.monotonic() > deadline:
                    raise AssertionError("space still readable after DeleteSpace")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _listed_status(osm, space_id: str):
    """The status ListSpaces reports for ``space_id``, paging through every space, or None."""
    for page in osm.get_paginator("list_spaces").paginate():
        for summary in page["spaces"]:
            if summary["spaceId"] == space_id:
                return summary["status"]
    return None


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new space settles at ACTIVE with the retention it was given and no unset memory expiry;
    after UpdateSpace, GetSpace reads the new retention at ACTIVE and ListSpaces reports ACTIVE.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    name = ctx.unique_name("sim2real-osm-life-")

    made = osm.create_space(
        name=name,
        eventExpiryDays=30,
        memoryStrategies=[],
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(_discard(ctx, osm, space_id))
    assert _SPACE_ID.match(space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"
    arn_shape = rf"^arn:aws[a-z-]*:osm:{re.escape(ctx.region)}:{ctx.account}:space/{space_id}$"
    assert re.match(arn_shape, made["arn"]), f"CreateSpace arn has shape {made['arn'][:40]!r}..."
    assert made["name"] == name, f"CreateSpace echoed name {made['name']!r}, sent {name!r}"
    assert made["status"] in ("CREATING", "ACTIVE"), f"CreateSpace status was {made['status']!r}"

    ready = _settled(ctx, osm, space_id)
    assert ready["arn"] == made["arn"], "GetSpace arn differs from the one CreateSpace returned"
    assert ready["eventExpiryDays"] == 30, f"eventExpiryDays read {ready.get('eventExpiryDays')!r}, set 30"
    assert "memoryExpiryDays" not in ready, (
        f"memoryExpiryDays was never set but GetSpace returned {ready.get('memoryExpiryDays')!r}"
    )
    assert ready.get("memoryStrategies", []) == [], (
        f"space made with no strategies lists {ready.get('memoryStrategies')!r}"
    )

    changed = osm.update_space(spaceId=space_id, eventExpiryDays=60)
    assert changed["spaceId"] == space_id, "UpdateSpace answered for a different space"
    assert changed["status"] in ("UPDATING", "ACTIVE"), f"UpdateSpace status was {changed['status']!r}"

    deadline = time.monotonic() + _within(ctx, 120)
    after = _settled(ctx, osm, space_id)
    while after.get("eventExpiryDays") != 60 and time.monotonic() < deadline:
        time.sleep(2)
        after = _settled(ctx, osm, space_id)
    assert after["eventExpiryDays"] == 60, (
        f"after the update settled eventExpiryDays read {after.get('eventExpiryDays')!r}, expected 60"
    )
    assert after["name"] == name, f"the update renamed the space to {after['name']!r}"
    # ListSpaces may trail GetSpace; poll until it converges.
    deadline = time.monotonic() + _within(ctx, 120)
    listed = _listed_status(osm, space_id)
    while listed != "ACTIVE" and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed_status(osm, space_id)
    assert listed == "ACTIVE", f"ListSpaces reports the settled space as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
