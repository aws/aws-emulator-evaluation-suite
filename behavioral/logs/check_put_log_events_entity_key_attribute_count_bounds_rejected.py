"""put-log-events-entity-key-attribute-count-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-entity-key-attribute-count-bounds-rejected"
GROUP = "entity-validation"
SERVICES = ["logs"]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutLogEvents to be refused, but it answered {result!r}")


def _stored_messages(logs, group: str, stream: str) -> list[str]:
    out: list[str] = []
    token = None
    while True:
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        page = logs.get_log_events(**kwargs)
        out.extend(e["message"] for e in page["events"])
        if not page["events"] or page.get("nextForwardToken") == token:
            return out
        token = page["nextForwardToken"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An entity's keyAttributes map takes 2 to 4 entries: 1 or 5 refuse the whole PutLogEvents
    call and store none of its events, while 2 and 4 pass the size bound and their events are kept.
    """
    logs = ctx.client("logs")
    # The SDK refuses a map under its minimum size before sending; the service must refuse it too.
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-behav-entcount-")
    stream = "key-attribute-count"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base = int(time.time() * 1000) - 60_000

    def put(message: str, offset: int, key_attributes: dict, client=logs):
        return client.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": base + offset, "message": message}],
            entity={"keyAttributes": key_attributes},
        )

    # The refused calls go first, so the accepted events read back last bound their absence.
    below = _refusal(lambda: put("one-key-attribute", 2, {"Type": "Service"}, unchecked))
    assert below == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'entity.keyAttributes' failed to satisfy "
        "constraint: Member must have length greater than or equal to 2",
    ), f"a one-entry keyAttributes map was refused with {below!r}"

    above = _refusal(lambda: put(
        "five-key-attributes", 4,
        {"Type": "Service", "Name": "orders", "Environment": "prod", "Identifier": "a",
         "ResourceType": "b"}))
    assert above == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'entity.keyAttributes' failed to satisfy "
        "constraint: Member must have length less than or equal to 4",
    ), f"a five-entry keyAttributes map was refused with {above!r}"

    at_min = put("two-key-attributes", 1, {"Type": "AWS::Service", "Name": "AWS::DynamoDB"})
    assert "rejectedEntityInfo" not in at_min, (
        f"a two-entry AWS::Service entity was flagged: {at_min.get('rejectedEntityInfo')!r}")
    assert "rejectedLogEventsInfo" not in at_min, (
        f"the two-entry batch had events rejected: {at_min.get('rejectedLogEventsInfo')!r}")

    at_max = put("four-key-attributes", 3,
                 {"Type": "Service", "Name": "orders", "Environment": "prod", "Identifier": "a"})
    assert "rejectedLogEventsInfo" not in at_max, (
        f"the four-entry batch had events rejected: {at_max.get('rejectedLogEventsInfo')!r}")

    want = ["two-key-attributes", "four-key-attributes"]
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    stored = _stored_messages(logs, group, stream)
    while stored != want and time.monotonic() < deadline:
        time.sleep(1)
        stored = _stored_messages(logs, group, stream)
    assert stored == want, (
        f"the stream holds {stored!r}; expected only the accepted batches {want!r} in timestamp "
        "order, with nothing from the refused calls")
    # A later accepted event becoming readable bounds a delayed store of the refused ones.
    later = put("later-two-key-attributes", 5, {"Type": "AWS::Service", "Name": "AWS::S3"})
    assert "rejectedLogEventsInfo" not in later, (
        f"the later two-entry batch had events rejected: {later.get('rejectedLogEventsInfo')!r}")
    want.append("later-two-key-attributes")
    deadline = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 30))
    stored = _stored_messages(logs, group, stream)
    while "later-two-key-attributes" not in stored and time.monotonic() < deadline:
        time.sleep(1)
        stored = _stored_messages(logs, group, stream)
    assert stored == want, (
        f"once a later accepted event was readable the stream held {stored!r}; expected "
        f"{want!r}, with nothing from the refused calls")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
