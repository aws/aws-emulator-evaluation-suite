"""put-log-events-entity-attribute-value-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-entity-attribute-value-length-bounds-rejected"
GROUP = "representation"
SERVICES = ["logs"]

_VALUE_BOUNDS_MESSAGE = (
    "1 validation error detected: Value at 'entity.attributes' failed to satisfy constraint: "
    "Map value must satisfy constraint: [Member must have length less than or equal to 512, "
    "Member must have length greater than or equal to 1]"
)


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutLogEvents was expected to be refused but returned {answer!r}")


def _stored_messages(logs, group, stream, want):
    """Messages in ``stream`` once every message in ``want`` is readable (bounded poll)."""
    deadline = time.monotonic() + 60
    while True:
        seen = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if want <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"stream held {seen!r}; still missing {sorted(want - set(seen))!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entity attribute value of 513 characters or of none refuses the whole PutLogEvents batch;
    values of 1 and 512 characters pass that bound and their events are stored.
    """
    logs = ctx.client("logs")
    # The SDK checks the lower bound itself; switch that off so the empty value reaches the service.
    unchecked = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-entattr-")
    stream = "attribute-bounds"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    identity = {"Type": "Service", "Name": group[-24:], "Environment": "check"}
    t0 = int(time.time() * 1000)

    def put(offset, message, host):
        return unchecked.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": t0 + offset, "message": message}],
            entity={"keyAttributes": identity, "attributes": {"Host": host}},
        )

    short = put(0, "host-of-one", "h")
    assert "rejectedEntityInfo" not in short, (
        f"a 1-character Host attribute rejected the entity: {short.get('rejectedEntityInfo')!r}")

    widest = put(1, "host-of-512", "h" * 512)
    assert widest.get("rejectedEntityInfo") == {"errorType": "EntitySizeTooLarge"}, (
        f"a 512-character Host value passes the length bound but the entity is too large; "
        f"rejectedEntityInfo was {widest.get('rejectedEntityInfo')!r}")

    over = _refusal(lambda: put(2, "host-of-513", "h" * 513))
    assert over == ("InvalidParameterException", _VALUE_BOUNDS_MESSAGE), (
        f"a 513-character attribute value was answered {over!r}")

    empty = _refusal(lambda: put(3, "host-of-zero", ""))
    assert empty == ("InvalidParameterException", _VALUE_BOUNDS_MESSAGE), (
        f"an empty attribute value was answered {empty!r}")

    after = put(4, "host-after", "h" * 40)
    assert "rejectedEntityInfo" not in after, (
        f"a valid attribute after the refusals was rejected: {after.get('rejectedEntityInfo')!r}")

    kept = {"host-of-one", "host-of-512", "host-after"}
    stored = _stored_messages(logs, group, stream, kept)
    refused = {"host-of-513", "host-of-zero"} & set(stored)
    assert not refused, f"events from refused batches were stored: {sorted(refused)!r}"
    assert sorted(stored) == sorted(kept), f"stream holds {stored!r}, expected exactly {sorted(kept)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
