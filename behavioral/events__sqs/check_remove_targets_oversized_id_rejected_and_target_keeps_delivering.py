"""remove-targets-oversized-id-rejected-and-target-keeps-delivering."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-targets-oversized-id-rejected-and-target-keeps-delivering"

GROUP = "target-management"

SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.target.bounds"

# The message AWS gives for any target id outside the TargetId constraints, listing all three.
_IDS_CONSTRAINT = (
    "Member must satisfy constraint: [Member must have length less than or equal to 64, "
    "Member must have length greater than or equal to 1, "
    r"Member must satisfy regular expression pattern: [\.\-_A-Za-z0-9]+]"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _publish(events, bus: str, marker: str) -> str:
    """Send one event carrying ``marker`` to ``bus`` and return the EventId AWS assigned."""
    resp = events.put_events(
        Entries=[{
            "EventBusName": bus,
            "Source": _SOURCE,
            "DetailType": "bounds-probe",
            "Detail": json.dumps({"marker": marker}),
        }]
    )
    assert resp["FailedEntryCount"] == 0, f"PutEvents reported a failed entry: {resp['Entries']!r}"
    return resp["Entries"][0]["EventId"]


def _await_marker(sqs, url: str, marker: str, budget_s: float = 120.0) -> dict:
    """Receive from ``url`` until the event carrying ``marker`` arrives; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    seen: list[str] = []
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            body = json.loads(m["Body"])
            got = body.get("detail", {}).get("marker")
            seen.append(got)
            if got == marker:
                return body
    raise AssertionError(f"event {marker!r} never reached the queue in {budget_s}s; saw {seen!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """RemoveTargets refuses a 65-character target id and leaves the 64-character target wired:
    the rule still lists it and still delivers to its queue, until the exact id removes it.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-xsvc-evq-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-evbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-evrule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException"
    ))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})

    # A target id at the 64-character maximum, built from characters the id pattern allows.
    target_id = (ctx.unique_name("sim2real-tid-") + "-" + "k" * 64)[:64]
    put = events.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": target_id, "Arn": queue_arn}]
    )
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[target_id]),
        "ResourceNotFoundException",
    ))
    assert put["FailedEntryCount"] == 0, f"PutTargets of a 64-character id failed: {put!r}"

    first_id = _publish(events, bus, "before-refusal")
    first = _await_marker(sqs, url, "before-refusal")
    assert first["id"] == first_id, (
        f"the queue received event id {first['id']!r}, not the one PutEvents returned {first_id!r}"
    )

    oversized = target_id + "x"
    got = _refusal(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[oversized]))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '[{oversized}]' at 'ids' failed to satisfy "
        f"constraint: {_IDS_CONSTRAINT}",
    ), f"RemoveTargets with a 65-character id answered {got!r}"

    listed = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [(t["Id"], t["Arn"]) for t in listed] == [(target_id, queue_arn)], (
        f"after the refused removal the rule lists {[t['Id'] for t in listed]!r}, "
        f"expected only its 64-character target"
    )

    second_id = _publish(events, bus, "after-refusal")
    second = _await_marker(sqs, url, "after-refusal")
    assert second["id"] == second_id, (
        f"the queue received event id {second['id']!r} after the refusal, expected {second_id!r}"
    )

    removed = events.remove_targets(Rule=rule, EventBusName=bus, Ids=[target_id])
    assert (removed["FailedEntryCount"], removed["FailedEntries"]) == (0, []), (
        f"RemoveTargets with the exact 64-character id reported {removed!r}"
    )
    remaining = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert remaining == [], f"after removing its only target the rule lists {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
