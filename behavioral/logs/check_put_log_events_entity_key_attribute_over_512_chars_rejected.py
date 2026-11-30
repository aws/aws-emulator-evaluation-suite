"""put-log-events-entity-key-attribute-over-512-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-entity-key-attribute-over-512-chars-rejected"
GROUP = "input-bounds"
SERVICES = ["logs"]

_VALUE_MAX = 512


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _stored(logs, group: str, stream: str) -> list[str]:
    events = logs.get_log_events(
        logGroupName=group, logStreamName=stream, startFromHead=True
    )["events"]
    return [e["message"] for e in events]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutLogEvents refuses a batch whose entity key attribute value is 513 characters and stores
    none of it; at 512 characters the request passes and only the entity is flagged as too large.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-pleek-")
    stream = "entity-bounds"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    def _entity(name: str) -> dict:
        return {"keyAttributes": {"Type": "Service", "Name": name, "Environment": "checkout"}}

    now = int(time.time() * 1000)
    # Control: a short value makes an entity AWS takes with no flag at all.
    plain = logs.put_log_events(
        logGroupName=group, logStreamName=stream, entity=_entity("cart"),
        logEvents=[{"timestamp": now, "message": "entity with a short name"}],
    )
    assert "rejectedEntityInfo" not in plain, (
        f"a short key attribute value was flagged: {plain.get('rejectedEntityInfo')!r}"
    )

    # At the length bound the request is valid; the entity alone trips the entity size limit.
    at_limit = logs.put_log_events(
        logGroupName=group, logStreamName=stream, entity=_entity("n" * _VALUE_MAX),
        logEvents=[{"timestamp": now + 1, "message": "entity value at the bound"}],
    )
    assert at_limit.get("rejectedEntityInfo") == {"errorType": "EntitySizeTooLarge"}, (
        f"a 512-character key attribute value answered {at_limit.get('rejectedEntityInfo')!r}"
    )
    assert "rejectedLogEventsInfo" not in at_limit, (
        f"events beside a flagged entity were rejected: {at_limit.get('rejectedLogEventsInfo')!r}"
    )

    got = _refusal(lambda: logs.put_log_events(
        logGroupName=group, logStreamName=stream, entity=_entity("n" * (_VALUE_MAX + 1)),
        logEvents=[{"timestamp": now + 2, "message": "entity value past the bound"}],
    ))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'entity.keyAttributes' failed to satisfy "
        "constraint: Map value must satisfy constraint: [Member must have length less than or "
        "equal to 512, Member must have length greater than or equal to 1]",
    )
    assert got == want, f"a 513-character key attribute value answered {got!r}, expected {want!r}"

    # The two accepted batches are stored; the refused one left nothing behind.
    expected = ["entity with a short name", "entity value at the bound"]
    deadline = time.monotonic() + 60
    stored = _stored(logs, group, stream)
    while len(stored) < len(expected) and time.monotonic() < deadline:
        time.sleep(2)
        stored = _stored(logs, group, stream)
    assert stored == expected, f"the stream holds {stored!r}, expected {expected!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
