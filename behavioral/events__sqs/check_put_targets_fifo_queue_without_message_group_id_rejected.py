"""put-targets-fifo-queue-without-message-group-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-fifo-queue-without-message-group-id-rejected"
GROUP = "sqs-parameters"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.fifo.nogroup"
_GROUP_ID = "sim2real-orders"


def _gone(undo, *missing: str):
    """Cleanup running ``undo``; only the listed not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _error(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call raises instead."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutTargets accepted a FIFO queue target with no message group: {resp!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutTargets refuses a FIFO queue target that names no SqsParameters message group and
    registers nothing; the same target with a MessageGroupId is accepted and delivers in it.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-fng-bus-")
    rule = ctx.unique_name("sim2real-xsvc-fng-rule-")
    queue = ctx.unique_name("sim2real-xsvc-fng-q-") + ".fifo"

    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(
        QueueName=queue,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule_arn = events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))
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
    # Registered before the refused call: a target accepted by mistake is still removed.
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["fifo-queue"]),
                         "ResourceNotFoundException"))

    got = _error(lambda: events.put_targets(
        Rule=rule, EventBusName=bus, Targets=[{"Id": "fifo-queue", "Arn": queue_arn}],
    ))
    assert got == (
        "ValidationException", "Parameter(s) SqsParameters must be specified for target: fifo-queue."
    ), f"PutTargets without SqsParameters was refused with {got!r}"

    registered = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert registered == [], f"the refused target was registered anyway: {registered!r}"

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "fifo-queue", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": _GROUP_ID},
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets with a MessageGroupId failed: {put['FailedEntries']!r}"

    marker = ctx.unique_name("fng-")
    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": _SOURCE, "DetailType": "FifoProbe",
        "Detail": json.dumps({"marker": marker}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    stop = time.monotonic() + 120
    arrived = []
    while time.monotonic() < stop and not arrived:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageSystemAttributeNames=["MessageGroupId"])
        for msg in resp.get("Messages", []):
            arrived.append((json.loads(msg["Body"]).get("detail", {}).get("marker"),
                            msg["Attributes"].get("MessageGroupId")))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    assert arrived == [(marker, _GROUP_ID)], (
        f"the FIFO queue received {arrived!r}, expected one message {marker!r} in group {_GROUP_ID!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
