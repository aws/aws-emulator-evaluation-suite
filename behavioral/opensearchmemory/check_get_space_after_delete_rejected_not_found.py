"""get-space-after-delete-rejected-not-found."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-space-after-delete-rejected-not-found'
GROUP = 'space-lifecycle'
SERVICES = ['opensearchmemory']

_READY_BUDGET_S = 900


def _cap(ctx, want: float) -> float:
    """Seconds to wait: ``want``, or less when the runner has less left."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _until_active(ctx, osm, space_id: str) -> None:
    deadline = time.monotonic() + _cap(ctx, _READY_BUDGET_S)
    while True:
        status = osm.get_space(spaceId=space_id)["status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"space did not become ACTIVE; last status {status!r}")
        time.sleep(2)


def _gone_or_raise(ctx, osm, space_id: str):
    """Teardown that deletes the space unless it is already gone, then waits for it to go."""

    def undo() -> None:
        deadline = time.monotonic() + _cap(ctx, 600)
        try:
            while osm.get_space(spaceId=space_id)["status"] in ("CREATING", "UPDATING"):
                if time.monotonic() > deadline:
                    raise AssertionError("space stuck before it could be deleted")
                time.sleep(2)
            osm.delete_space(spaceId=space_id)
            while True:
                osm.get_space(spaceId=space_id)
                if time.monotonic() > deadline:
                    raise AssertionError("space still present after its delete")
                time.sleep(2)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _turns(text: str) -> dict:
    return {"conversational": {"unified": {"source": {"object": {
        "messages": [{"role": "USER", "content": {"text": text}}]}}}}}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteSpace finishes, GetSpace, CreateEvent and a second DeleteSpace on that space all
    fail with ResourceNotFoundException, though the same calls worked while it was ACTIVE.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/memory-spaces.html
    """
    osm = ctx.client("opensearchmemory")
    made = osm.create_space(
        name=ctx.unique_name("sim2real-osm-gone-"),
        memoryStrategies=[],
        tags=[{"key": "sim2real", "value": CHECK}],
        clientToken=str(uuid.uuid4()),
    )
    space_id = made["spaceId"]
    ctx.on_cleanup(_gone_or_raise(ctx, osm, space_id))
    assert re.fullmatch(r"sp-[a-f0-9]{12}", space_id), f"spaceId shape {space_id!r}"
    _until_active(ctx, osm, space_id)

    actor = f"actor-{uuid.uuid4().hex[:12]}"
    session = f"session-{uuid.uuid4().hex[:12]}"
    live = osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session,
        payload=_turns("The customer asked about a refund."), infer=False,
    )["event"]
    assert live["spaceId"] == space_id, f"event filed under space {live['spaceId']!r}"

    osm.delete_space(spaceId=space_id)

    deadline = time.monotonic() + _cap(ctx, 600)
    while True:
        try:
            status = osm.get_space(spaceId=space_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            break
        assert time.monotonic() < deadline, f"GetSpace still finds the space, status {status!r}"
        time.sleep(2)

    def _not_found(got: tuple[str, str]) -> bool:
        return got[0] == "ResourceNotFoundException" and "not found" in got[1].lower()

    got = _refusal(lambda: osm.get_space(spaceId=space_id))
    assert _not_found(got), f"GetSpace on the deleted space: {got!r}"
    got = _refusal(lambda: osm.create_event(
        spaceId=space_id, actorId=actor, sessionId=session,
        payload=_turns("A follow-up after deletion."), infer=False,
    ))
    assert _not_found(got), f"CreateEvent on the deleted space: {got!r}"
    got = _refusal(lambda: osm.delete_space(spaceId=space_id))
    assert _not_found(got), f"DeleteSpace repeated: {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
