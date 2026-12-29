"""update-space-added-strategy-accepts-memories-it-refused-before."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-space-added-strategy-accepts-memories-it-refused-before"
GROUP = "space-strategies"
SERVICES = ["opensearchmemory"]

_ACTOR = "cyclist-9"
_KEPT = "routes"
_ADDED = "repairs"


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


def _settled(ctx, osm, space_id: str) -> dict:
    """GetSpace once the space reads ACTIVE; FAILED or the deadline fails the check."""
    end = time.monotonic() + _budget(ctx, 600.0)
    while True:
        space = _space_or_none(osm, space_id) or {}
        if space.get("status") == "ACTIVE":
            return space
        if space.get("status") == "FAILED" or time.monotonic() > end:
            raise AssertionError(f"the space did not settle ACTIVE; it reads {space.get('status')!r}")
        time.sleep(2)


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


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an answer instead fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A space refuses CreateMemory for a strategy it does not declare; once UpdateSpace adds that
    strategy and the space settles ACTIVE, the same write is accepted and listed under it.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/MemoryAPIReference/API_UpdateSpace.html
    """
    osm = ctx.client("opensearchmemory")
    kept = {"type": "SEMANTIC", "name": _KEPT}
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-addstrat-"),
        memoryStrategies=[kept],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _remove_space(ctx, osm, sid))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), (
        f"CreateSpace returned a space id of length {len(space_id)}, not sp- and 12 hex digits"
    )
    before = _settled(ctx, osm, space_id)
    declared = sorted((s["type"], s["name"]) for s in before["memoryStrategies"])
    assert declared == [("SEMANTIC", _KEPT)], f"the new space declares {declared!r}"

    def remember(strategy: str, text: str) -> str:
        memory_id = osm.create_memory(spaceId=space_id, name=strategy, actorId=_ACTOR,
                                      content=text)["memory"]["memoryId"]
        assert re.fullmatch(r"[!-~]{1,128}", memory_id), (
            f"CreateMemory returned a memoryId of length {len(memory_id)}, not 1-128 visible characters"
        )
        return memory_id

    def listed(strategy: str) -> list:
        page = osm.list_memories(
            spaceId=space_id, actorIds=[_ACTOR], maxResults=50,
            memoryStrategies=[{"memoryType": "SEMANTIC", "memoryStrategyNames": [strategy]}],
        )
        return sorted(m["memoryId"] for m in page["memories"])

    route_id = remember(_KEPT, "The user rides the river path to work.")
    got = _refused(lambda: remember(_ADDED, "The user carries a spare inner tube."))
    undeclared = (f"name '{_ADDED}' does not match any strategy declared on space {space_id};"
                  " declare the strategy before submitting a pre-formed memory to it")
    assert got == ("ValidationException", undeclared), (
        f"a memory for the undeclared strategy was refused as {got!r}"
    )

    changed = osm.update_space(spaceId=space_id,
                               memoryStrategies=[kept, {"type": "SEMANTIC", "name": _ADDED}])
    assert changed["spaceId"] == space_id, "UpdateSpace answered for another space id"
    assert changed["status"] in ("UPDATING", "ACTIVE"), (
        f"UpdateSpace adding a strategy answered status {changed['status']!r}"
    )
    after = _settled(ctx, osm, space_id)
    declared = sorted((s["type"], s["name"]) for s in after["memoryStrategies"])
    assert declared == [("SEMANTIC", _ADDED), ("SEMANTIC", _KEPT)], (
        f"after the update the space declares {declared!r}"
    )

    repair_id = remember(_ADDED, "The user carries a spare inner tube.")
    assert repair_id != route_id, "the second memory reused the first memory's id"

    # Written memories are indexed asynchronously; each listing is polled until it holds its own.
    for strategy, want in ((_ADDED, [repair_id]), (_KEPT, [route_id])):
        end = time.monotonic() + _budget(ctx, 300.0)
        while (ids := listed(strategy)) != want:
            if time.monotonic() > end:
                raise AssertionError(
                    f"strategy {strategy!r} lists {len(ids)} memory id(s), not its one memory"
                )
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
