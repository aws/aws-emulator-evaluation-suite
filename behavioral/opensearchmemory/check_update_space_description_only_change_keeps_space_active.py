"""update-space-description-only-change-keeps-space-active."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-space-description-only-change-keeps-space-active"
GROUP = "space-strategies"
SERVICES = ["opensearchmemory"]

_STRATEGY = "pantry"
_FIRST = "Items the user keeps in stock."
_SECOND = "Groceries the user buys every week."


def _budget(ctx, cap_s: float, reserve_s: float = 60.0) -> float:
    """``cap_s`` or less, so ``reserve_s`` of the runner's time stays for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - reserve_s))


def _space_or_none(osm, space_id: str):
    try:
        return osm.get_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_space(ctx, osm, space_id: str) -> None:
    """Delete the space once it accepts the delete, then read until it is gone."""
    end = time.monotonic() + _budget(ctx, 300.0, reserve_s=5.0)
    pause = 1.0
    for attempt in range(10):
        try:
            osm.delete_space(spaceId=space_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9 or time.monotonic() > end:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    while _space_or_none(osm, space_id) is not None:
        if time.monotonic() > end:
            raise AssertionError("the space was still readable after DeleteSpace was accepted")
        time.sleep(2)


def _descriptions(space: dict) -> dict:
    return {s["name"]: s.get("description") for s in space["memoryStrategies"]}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateSpace that only changes a strategy's description keeps the space ACTIVE in the
    UpdateSpace answer and in every later GetSpace, and GetSpace eventually returns the new
    description.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/MemoryAPIReference/API_UpdateSpace.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-desc-"),
        memoryStrategies=[{"type": "SEMANTIC", "name": _STRATEGY, "description": _FIRST}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace returned a space id of length {len(space_id)}, not sp- and 12 hex digits"
    )

    end = time.monotonic() + _budget(ctx, 300.0)
    while (space := _space_or_none(osm, space_id) or {}).get("status") != "ACTIVE":
        if space.get("status") == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"the new space did not become ACTIVE; it reads {space.get('status')!r}")
        time.sleep(2)
    assert _descriptions(space) == {_STRATEGY: _FIRST}, (
        f"the new space reads strategy descriptions {_descriptions(space)!r}"
    )
    retention = (space.get("eventExpiryDays"), space.get("memoryExpiryDays"))

    changed = osm.update_space(
        spaceId=space_id,
        memoryStrategies=[{"type": "SEMANTIC", "name": _STRATEGY, "description": _SECOND}],
    )
    assert (changed["spaceId"], changed["status"]) == (space_id, "ACTIVE"), (
        f"a description-only UpdateSpace answered status {changed['status']!r}"
    )

    # Reads may lag the write: poll until the new description shows, requiring ACTIVE on each read.
    end = time.monotonic() + _budget(ctx, 120.0)
    while True:
        space = osm.get_space(spaceId=space_id)
        assert space["status"] == "ACTIVE", (
            f"after a description-only update the space reads {space['status']!r}"
        )
        if _descriptions(space) == {_STRATEGY: _SECOND}:
            break
        if time.monotonic() > end:
            raise AssertionError(f"GetSpace still reads descriptions {_descriptions(space)!r}")
        time.sleep(2)
    kept = (space.get("eventExpiryDays"), space.get("memoryExpiryDays"))
    assert kept == retention, f"the update changed retention from {retention!r} to {kept!r}"
    strategies = [(s["type"], s["name"]) for s in space["memoryStrategies"]]
    assert strategies == [("SEMANTIC", _STRATEGY)], f"the space now declares {strategies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
