"""put-events-entry-event-bus-name-with-slash-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-entry-event-bus-name-with-slash-rejected"
GROUP = "put-events"
SERVICES = ["events", "sqs"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "sim2real.put-events-bus-name"
_BUS_PATTERN = (
    "(arn:aws[\\w-]*:events:[a-z]+-[a-z]+-[\\w-]+:[0-9]{12}:event-bus\\/)?[\\.\\-_A-Za-z0-9]+"
)


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, yet it returned {out!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _entry(bus: str, marker: str) -> dict:
    return {
        "Source": _SOURCE,
        "DetailType": "bus-name-probe",
        "Detail": json.dumps({"marker": marker}),
        "EventBusName": bus,
    }


def _markers(sqs, url: str) -> list:
    """Markers of the events one short receive returns, deleting what it read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    seen = []
    for m in msgs:
        seen.append(json.loads(m["Body"])["detail"]["marker"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _await_marker(sqs, url: str, marker: str, *, budget_s: float = 120.0) -> float:
    """Seconds until ``marker`` arrives on the queue; raises when the budget runs out."""
    start = time.monotonic()
    while True:
        if marker in _markers(sqs, url):
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"event {marker!r} never reached the queue in {budget_s}s")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PutEvents refuses a whole batch when one entry's EventBusName holds a '/', so its valid
    sibling is not delivered either; sent alone, that sibling reaches the rule's queue.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-pebn-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    bus = ctx.unique_name("sim2real-pebn-bus-")
    ev.create_event_bus(Name=bus, Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-pebn-rule-")
    rule_arn = ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        State="ENABLED",
        Tags=_TAGS,
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})

    out = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(
        _teardown(
            lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
            "ResourceNotFoundException",
        )
    )
    assert out["FailedEntryCount"] == 0, f"the queue target was refused: {out['FailedEntries']!r}"

    sent = ev.put_events(Entries=[_entry(bus, "control")])
    assert sent["FailedEntryCount"] == 0, f"the control event was refused: {sent['Entries']!r}"
    latency = _await_marker(sqs, url, "control")

    slashed = f"{bus}/x"
    got = _refusal(
        lambda: ev.put_events(Entries=[_entry(slashed, "refused"), _entry(bus, "sibling")])
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{slashed}' at 'entries.1.member.eventBusName' "
        f"failed to satisfy constraint: Member must satisfy regular expression pattern: "
        f"{_BUS_PATTERN}",
    )
    assert got == want, f"an entry bus name with '/' answered {got!r}, expected {want!r}"

    # Hold absence for three times the control's measured delivery latency, at least 10 s.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    leaked = []
    while time.monotonic() < deadline:
        leaked.extend(_markers(sqs, url))
    assert leaked == [], f"events from the refused batch reached the queue: {leaked!r}"

    resent = ev.put_events(Entries=[_entry(bus, "sibling")])
    assert resent["FailedEntryCount"] == 0, f"the sibling sent alone was refused: {resent!r}"
    _await_marker(sqs, url, "sibling")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
