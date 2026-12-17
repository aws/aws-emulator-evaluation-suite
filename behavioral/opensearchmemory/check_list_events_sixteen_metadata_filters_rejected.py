"""list-events-sixteen-metadata-filters-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-sixteen-metadata-filters-rejected"
GROUP = "events"
SERVICES = ["opensearchmemory"]

_SPACE_ID = r"sp-[a-f0-9]{12}"


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(0.0, left - 60.0)


def _wait_active(ctx, osm, space_id: str) -> None:
    """Poll GetSpace until ACTIVE; a not-found right after CreateSpace is the documented window."""
    deadline = time.monotonic() + min(600.0, _left(ctx, 600.0))
    status = None
    while time.monotonic() < deadline:
        try:
            status = osm.get_space(spaceId=space_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == "ACTIVE":
            return
        assert status != "FAILED", "the space reached FAILED instead of ACTIVE"
        time.sleep(2)
    raise AssertionError(f"the space never reached ACTIVE; last status {status!r}")


def _delete_space(osm, space_id: str) -> None:
    """Delete the space, then poll until it is gone or DELETING; it holds no key, role or bucket."""
    try:
        osm.delete_space(spaceId=space_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    status = None
    while time.monotonic() < deadline:
        try:
            status = osm.get_space(spaceId=space_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    if status != "DELETING":
        raise AssertionError(f"the space reads {status!r} 45 s after DeleteSpace")


def _event_ids(osm, space_id: str, actor: str, session: str, filters: dict) -> list[str]:
    """Every event id ListEvents returns for ``filters``, following nextToken to the end."""
    ids: list[str] = []
    kwargs = {"spaceId": space_id, "actorId": actor, "sessionId": session,
              "metadataFilters": filters}
    while True:
        page = osm.list_events(**kwargs)
        ids.extend(e["eventId"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return ids
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListEvents takes up to 15 metadataFilters: 15 pairs return the event that carries them all,
    and a sixteenth pair is refused with ValidationException and the modelled length message.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-events.html
    """
    osm = ctx.client("opensearchmemory")
    space = osm.create_space(
        name=ctx.unique_name("sim2real-behav-osm-"),
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = space["spaceId"]
    ctx.on_cleanup(lambda sid=space_id: _delete_space(osm, sid))
    assert re.fullmatch(_SPACE_ID, space_id), f"spaceId {space_id!r} is not sp- and 12 hex digits"
    _wait_active(ctx, osm, space_id)

    actor, session = "actor-filters", "session-filters"
    metadata = {f"k{i:02d}": f"v{i:02d}" for i in range(1, 16)}
    created = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session, metadata=metadata, infer=False,
        payload={"structuredData": {"source": {"json": {"step": "filtered"}}}},
        clientToken=str(uuid.uuid4()),
    )["event"]
    event_id = created["eventId"]
    assert event_id, f"CreateEvent returned no eventId: {created!r}"

    deadline = time.monotonic() + min(120.0, _left(ctx, 120.0))
    matched: list[str] = []
    while time.monotonic() < deadline:
        matched = _event_ids(osm, space_id, actor, session, metadata)
        if matched:
            break
        time.sleep(2)
    assert matched == [event_id], (
        f"ListEvents with all 15 of the event's pairs returned {matched!r}, expected only its event"
    )

    one_off = dict(metadata, k15="other")
    miss = _event_ids(osm, space_id, actor, session, one_off)
    assert miss == [], f"15 pairs with one value the event lacks still returned {miss!r}"

    sixteen = dict(metadata, k16="v16")
    got = _error(lambda: osm.list_events(spaceId=space_id, actorId=actor, sessionId=session,
                                         metadataFilters=sixteen))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'metadataFilters' failed to satisfy constraint: "
        "Member must have length less than or equal to 15",
    ), (
        f"16 metadataFilters gave {got!r}, expected ValidationException with its exact message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
