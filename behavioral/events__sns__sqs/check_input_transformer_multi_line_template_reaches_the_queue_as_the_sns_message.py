"""input-transformer-multi-line-template-reaches-the-queue-as-the-sns-message."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-transformer-multi-line-template-reaches-the-queue-as-the-sns-message"
GROUP = "transform"
SERVICES = ["events", "sns", "sqs"]

# Each quoted line is one line of text output; the rule-name variable is reserved.
_TEMPLATE = '"Order <order> is <status>"\n"Matched by <aws.events.rule-name>"'


def _gone(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _notification(ctx, sqs, queue_url: str) -> dict:
    """The first SNS envelope received from the queue, inside the check's remaining time."""
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 30)
    while True:
        msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=1,
                                   WaitTimeSeconds=2).get("Messages", [])
        if msgs:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msgs[0]["ReceiptHandle"])
            return json.loads(msgs[0]["Body"])
        if time.monotonic() > deadline:
            raise AssertionError("no notification reached the queue from the rule's topic target")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule's multi-line string input template reaches an SNS topic target as the notification
    Message, each quoted line filled from the event and the reserved rule-name variable.
    """
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-xform-")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag)["EventBusArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-xform-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-xform-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    rule = ctx.unique_name("sim2real-xsvc-xform-")
    source = ctx.unique_name("sim2real.orders.")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, Tags=tag,
        EventPattern=json.dumps({"source": [source], "detail-type": ["OrderChanged"]}),
    )["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                         "ResourceNotFoundException"))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sns:Publish", "Resource": topic,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    }))
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "topic", "Arn": topic,
        "InputTransformer": {
            "InputPathsMap": {"order": "$.detail.order", "status": "$.detail.status"},
            "InputTemplate": _TEMPLATE,
        },
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets reported failures: {put['FailedEntries']!r}"
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["topic"]),
                         "ResourceNotFoundException"))

    order = ctx.unique_name("ord-")
    sent = events.put_events(Entries=[{
        "EventBusName": bus_arn, "Source": source, "DetailType": "OrderChanged",
        "Detail": json.dumps({"order": order, "status": "shipped", "total": 12}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents reported failures: {sent['Entries']!r}"

    envelope = _notification(ctx, sqs, queue_url)
    assert (envelope["Type"], envelope["TopicArn"]) == ("Notification", topic), (
        f"the queue should hold a Notification from the rule's topic, got "
        f"{envelope['Type']!r} from a {'matching' if envelope['TopicArn'] == topic else 'different'} topic"
    )
    expected = f'"Order {order} is shipped"\n"Matched by {rule}"'
    assert envelope["Message"] == expected, (
        f"the Message should be the filled template, each line still quoted; expected "
        f"{expected!r}, got {envelope['Message']!r}"
    )
    assert "Subject" not in envelope, (
        f"a rule target publishes without a Subject, got {envelope['Subject']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
