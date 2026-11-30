"""put-targets-input-paths-map-over-100-entries-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-input-paths-map-over-100-entries-rejected"
GROUP = "targets"
SERVICES = ["events", "sqs"]

_HEAD = "1 validation error detected: Value '{"
_TAIL = (
    "}' at 'targets.1.member.inputTransformer.inputPathsMap' failed to satisfy constraint: "
    "Member must have length less than or equal to 100"
)


def _gone(undo, missing: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _paths(n: int) -> dict[str, str]:
    return {f"f{i:03d}": f"$.detail.f{i:03d}" for i in range(n)}


def _echoed_map(message: str) -> dict[str, str] | None:
    """The ``key=value`` pairs the message echoes between its fixed text, or None if it does not."""
    if not (message.startswith(_HEAD) and message.endswith(_TAIL)):
        return None
    inner = message[len(_HEAD) : len(message) - len(_TAIL)]
    pairs = {}
    for item in inner.split(", "):
        key, sep, value = item.partition("=")
        if not sep or key in pairs:
            return None
        pairs[key] = value
    return pairs


def _target_ids(events, rule: str, bus: str) -> dict[str, dict]:
    got, token = {}, None
    while True:
        kw = {"Rule": rule, "EventBusName": bus}
        if token:
            kw["NextToken"] = token
        page = events.list_targets_by_rule(**kw)
        got.update({t["Id"]: t for t in page["Targets"]})
        token = page.get("NextToken")
        if not token:
            return got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutTargets refuses an InputTransformer whose InputPathsMap holds 101 entries, echoing every
    entry it was sent, and stores nothing for that target; 100 entries and an empty map are accepted
    and ListTargetsByRule reads back only those two targets.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-evpathmap-")

    url = sqs.create_queue(QueueName=f"{stem}-q", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    bus = f"{stem}-bus"
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = f"{stem}-rule"
    events.put_rule(Name=rule, EventBusName=bus,
                    EventPattern='{"source":["com.example.inventory"]}')
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))
    ctx.on_cleanup(_gone(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["at-limit", "no-paths"]),
        "ResourceNotFoundException"))

    over = _paths(101)
    try:
        answer = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
            "Id": "over-limit", "Arn": queue_arn,
            "InputTransformer": {"InputPathsMap": over, "InputTemplate": '"<f000>"'}}])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"PutTargets with 101 InputPathsMap entries was accepted: {answer!r}")
    assert code == "ValidationException", (
        f"101 entries were refused with {code!r}: {message[:300]!r}"
    )
    # AWS echoes the map in an order of its own: the text around it is exact, the entries unordered.
    assert message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"the refusal does not read {_HEAD!r}<entries>{_TAIL!r}; it reads {message[:300]!r}"
    )
    echoed = _echoed_map(message)
    assert echoed is not None, (
        f"the echoed entries do not parse as key=value pairs: {message[:300]!r}"
    )
    assert echoed == over, (
        f"the refusal echoes {len(echoed)} entries, of which "
        f"{sum(1 for k, v in echoed.items() if over.get(k) == v)} match the 101 sent"
    )

    at_limit = _paths(100)
    for target in (
        {"Id": "at-limit", "Arn": queue_arn,
         "InputTransformer": {"InputPathsMap": at_limit, "InputTemplate": '"<f000>-<f099>"'}},
        {"Id": "no-paths", "Arn": queue_arn,
         "InputTransformer": {"InputPathsMap": {}, "InputTemplate": '"fixed"'}},
    ):
        put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[target])
        assert (put["FailedEntryCount"], put["FailedEntries"]) == (0, []), (
            f"PutTargets of {target['Id']!r} answered {put!r}"
        )

    stored = _target_ids(events, rule, bus)
    assert sorted(stored) == ["at-limit", "no-paths"], f"the rule holds targets {sorted(stored)!r}"
    kept = stored["at-limit"]["InputTransformer"]
    assert kept == {"InputPathsMap": at_limit, "InputTemplate": '"<f000>-<f099>"'}, (
        f"the 100-entry target reads back with {len(kept.get('InputPathsMap', {}))} entries"
    )
    empty = stored["no-paths"]["InputTransformer"]
    assert empty == {"InputPathsMap": {}, "InputTemplate": '"fixed"'}, (
        f"the empty-map target reads back as {empty!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
