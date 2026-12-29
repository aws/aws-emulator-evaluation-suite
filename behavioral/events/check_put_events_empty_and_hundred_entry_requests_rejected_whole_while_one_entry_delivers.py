"""put-events-empty-and-hundred-entry-requests-rejected-whole-while-one-entry-delivers."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-empty-and-hundred-entry-requests-rejected-whole-while-one-entry-delivers"
GROUP = "put-events"
SERVICES = ["events"]

_DETAIL_TYPE = "sim2real-count"
_TARGET_ID = "count-queue"
_MODEL_MAX = 10
_LARGE_BATCH = 100
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {result!r}")


def _event_id(entry: dict, what: str) -> str:
    """The EventId PutEvents returned for one accepted entry, which is a lower-case UUID."""
    event_id = entry.get("EventId")
    assert isinstance(event_id, str) and _UUID.fullmatch(event_id), (
        f"{what} came back with EventId {event_id!r}, not a lower-case UUID"
    )
    return event_id


def _entry(bus: str, source: str, tag: str) -> dict:
    return {"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
            "Detail": json.dumps({"tag": tag})}


def _as_echoed(entry: dict) -> str:
    """One entry as the length refusal echoes it back, from the fields this check sent."""
    return (
        "PutEventsRequestEntry(time=null, source={Source}, resources=null, detailType={DetailType}, "
        "eventGroupId=null, detail={Detail}, eventBusName={EventBusName}, traceHeader=null, "
        "kmsKeyIdentifier=null, internalMetadata=null)"
    ).format(**entry)


def _collect(sqs, queue_url: str, into: dict, deadline: float) -> None:
    """Receive once, keep each delivered detail tag by event id, and delete what was read."""
    wait = int(max(0.0, min(5.0, deadline - time.monotonic())))
    got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=wait).get("Messages", [])
    for msg in got:
        env = json.loads(msg["Body"])
        into[env["id"]] = env["detail"].get("tag")
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents takes 1 to 10 entries: an empty request and a 100-entry one are each refused with
    a ValidationException and deliver nothing, while a single entry on the same rule is delivered.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEvents.html
    """
    events = ctx.client("events")
    # The SDK would refuse an empty list itself; the service must be the one that answers.
    unchecked = ctx.client("events", config=Config(parameter_validation=False))
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-count-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-count-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda b=bus: events.delete_event_bus(Name=b),
                             "ResourceNotFoundException"))

    source = ctx.unique_name("sim2real.count.")
    rule = ctx.unique_name("sim2real-count-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [source]}),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule, b=bus: events.delete_rule(Name=r, EventBusName=b),
                             "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CountRuleSends",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": _TARGET_ID, "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.remove_targets(Rule=r, EventBusName=b, Ids=[_TARGET_ID]),
        "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"

    delivered: dict = {}
    # A rule's new target may miss the first events, so probe until one probe event is delivered;
    # the slowest successful probe sets how long the refused requests' absence is held.
    probe_ids: set = set()
    latency = 0.0
    for attempt in range(10):
        started = time.monotonic()
        sent = events.put_events(Entries=[_entry(bus, source, f"probe-{attempt}")])
        assert sent["FailedEntryCount"] == 0, f"a probe event was refused: {sent['Entries']!r}"
        probe_ids.add(_event_id(sent["Entries"][0], f"probe event {attempt}"))
        deadline = started + 10.0
        while time.monotonic() < deadline and not probe_ids & set(delivered):
            _collect(sqs, queue_url, delivered, deadline)
        if probe_ids & set(delivered):
            latency = time.monotonic() - started
            break
    assert probe_ids & set(delivered), f"none of {len(probe_ids)} probe events reached the queue"

    got = _refusal(lambda: unchecked.put_events(Entries=[]))
    empty = ("ValidationException",
             "1 validation error detected: Value '[]' at 'entries' failed to satisfy constraint: "
             "Member must have length greater than or equal to 1")
    assert got == empty, f"an empty Entries list must be refused with {empty!r}, got {got!r}"

    batch = [_entry(bus, source, ctx.unique_name(f"batch-{i}-")) for i in range(_LARGE_BATCH)]
    refused_tags = {e["Detail"] for e in batch}
    got = _refusal(lambda: events.put_events(Entries=batch))
    echoed = ", ".join(_as_echoed(e) for e in batch)
    over = ("ValidationException",
            f"1 validation error detected: Value '[{echoed}]' at 'entries' failed to satisfy "
            f"constraint: Member must have length less than or equal to {_MODEL_MAX}")
    assert got == over, (
        f"a {_LARGE_BATCH}-entry request must be refused with ValidationException and the "
        f"{_MODEL_MAX}-entry bound; got code {got[0]!r} and a message of {len(got[1])} characters "
        f"ending {got[1][-160:]!r}"
    )

    single = _entry(bus, source, ctx.unique_name("single-"))
    sent = events.put_events(Entries=[single])
    assert sent["FailedEntryCount"] == 0 and len(sent["Entries"]) == 1, (
        f"a one-entry request must be accepted, got {sent['Entries']!r}"
    )
    single_id = _event_id(sent["Entries"][0], "the one-entry request")

    # Hold the queue open past the single entry's arrival, sized off the probe's latency, so a
    # refused entry delivered late is caught.
    hold_until = time.monotonic() + max(15.0, 3.0 * latency)
    left = ctx.time_left()
    left = 900.0 if left is None else left
    arrive_by = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    while single_id not in delivered or time.monotonic() < hold_until:
        if single_id not in delivered and time.monotonic() >= arrive_by:
            raise AssertionError("the one-entry request's event never reached the queue")
        _collect(sqs, queue_url, delivered, max(hold_until, time.monotonic() + 1.0))

    assert delivered[single_id] == json.loads(single["Detail"])["tag"], (
        f"the one-entry event arrived with tag {delivered[single_id]!r}"
    )
    leaked = sorted(t for t in delivered.values()
                    if t is not None and json.dumps({"tag": t}) in refused_tags)
    assert leaked == [], (
        f"{len(leaked)} entr(ies) of the refused {_LARGE_BATCH}-entry request reached the target"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
