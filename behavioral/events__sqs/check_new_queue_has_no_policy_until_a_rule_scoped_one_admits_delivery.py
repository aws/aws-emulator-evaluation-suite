"""new-queue-has-no-policy-until-a-rule-scoped-one-admits-delivery."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-queue-has-no-policy-until-a-rule-scoped-one-admits-delivery"
GROUP = "queue-policy"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.queue.policy"


def _gone(undo, *missing: str):
    """Cleanup running ``undo``; only the listed not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _await_marker(sqs, url: str, marker: str, budget_s: float = 120.0) -> list:
    """Receive from ``url`` until a body whose detail.marker is ``marker`` arrives; return all seen."""
    stop = time.monotonic() + budget_s
    seen: list = []
    while time.monotonic() < stop:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            body = json.loads(msg["Body"])
            seen.append(body)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if any(b.get("detail", {}).get("marker") == marker for b in seen):
            return seen
    raise AssertionError(f"no event with marker {marker!r} reached the queue in {budget_s}s; got {seen!r}")


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A freshly created queue carries no resource policy, and a rule's events reach it once a
    policy admitting events.amazonaws.com for exactly that rule's ARN is set and read back intact.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-qp-bus-")
    rule = ctx.unique_name("sim2real-xsvc-qp-rule-")
    queue = ctx.unique_name("sim2real-xsvc-qp-q-")

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))

    every = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert "QueueArn" in every, f"All attributes of the new queue lack QueueArn: {sorted(every)!r}"
    assert "Policy" not in every, f"a new queue already reports a Policy: {every.get('Policy')!r}"
    asked = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])
    assert "Policy" not in asked.get("Attributes", {}), (
        f"asking a new queue for Policy alone returned {asked.get('Attributes')!r}"
    )
    queue_arn = every["QueueArn"]

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RuleDeliveryOnly",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    stored = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    assert json.loads(stored["Policy"]) == policy, (
        f"the queue policy read back as {stored['Policy']!r}, not the document that was set"
    )

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "own-queue", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["own-queue"]),
                         "ResourceNotFoundException"))

    marker = ctx.unique_name("m-")
    sent = events.put_events(Entries=[{
        "EventBusName": bus,
        "Source": _SOURCE,
        "DetailType": "PolicyProbe",
        "Detail": json.dumps({"marker": marker}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    event_id = sent["Entries"][0]["EventId"]

    seen = _await_marker(sqs, url, marker)
    ours = [b for b in seen if b.get("detail", {}).get("marker") == marker]
    assert [b["id"] for b in ours] == [event_id], (
        f"delivered event ids {[b['id'] for b in ours]!r}, expected only the sent {event_id!r}"
    )
    assert ours[0]["source"] == _SOURCE and ours[0]["detail-type"] == "PolicyProbe", (
        f"delivered envelope source/detail-type were {ours[0]['source']!r}/{ours[0]['detail-type']!r}"
    )
    assert ours[0]["resources"] == [], f"delivered resources were {ours[0]['resources']!r}, expected []"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
