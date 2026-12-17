"""input-transformer-json-template-types-each-placeholder-in-the-sns-message."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-transformer-json-template-types-each-placeholder-in-the-sns-message"
GROUP = "transform"
SERVICES = ["events", "sns"]

_SOURCE = "sim2real.shapes"
# Quoted placeholders become strings, unquoted ones carry the extracted JSON value as it is.
_TEMPLATE = ('{"sku": "<sku>", "count": <count>, "box": <box>, "flags": <flags>,'
             ' "label": "<sku> x<count>", "rule": "<aws.events.rule-name>"}')
_PATHS = {"sku": "$.detail.sku", "count": "$.detail.count", "box": "$.detail.box",
          "flags": "$.detail.flags"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rule(events, rule: str, bus: str) -> None:
    """Detach every target of ``rule`` and then delete the rule."""
    ids = [t["Id"] for t in events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]]
    if ids:
        events.remove_targets(Rule=rule, EventBusName=bus, Ids=ids)
    events.delete_rule(Name=rule, EventBusName=bus)


def _first_message(ctx, sqs, url: str):
    """The raw body of the first message the queue receives, or None once the wait ends."""
    left = ctx.time_left()
    wait = 150.0 if left is None else max(10.0, min(150.0, left - 40.0))
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                   WaitTimeSeconds=2).get("Messages", [])
        if msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msgs[0]["ReceiptHandle"])
            return msgs[0]["Body"]
    return None


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A JSON-object InputTemplate publishes to an SNS topic a message where quoted placeholders
    are strings and unquoted ones keep the event's number, object and array values.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html
    """
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-shape-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-shape-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [_SOURCE]}), Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, rule, bus), "ResourceNotFoundException"))

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-shape-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sns:Publish", "Resource": topic,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-shape-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "shaped", "Arn": topic,
        "InputTransformer": {"InputPathsMap": _PATHS, "InputTemplate": _TEMPLATE}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    stored = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [t["InputTransformer"] for t in stored] == [
        {"InputPathsMap": _PATHS, "InputTemplate": _TEMPLATE}], (
        f"the rule stores the transformer as {[t.get('InputTransformer') for t in stored]!r}"
    )

    sku = ctx.unique_name("sku")
    detail = {"sku": sku, "count": 7, "box": {"w": 2, "h": 3}, "flags": ["fragile", "dry"]}
    sent = events.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE,
                                       "DetailType": "shapes", "Detail": json.dumps(detail)}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    body = _first_message(ctx, sqs, url)
    assert body is not None, "the transformed event never reached the topic's subscriber"
    got = json.loads(body)
    want = {"sku": sku, "count": 7, "box": {"w": 2, "h": 3}, "flags": ["fragile", "dry"],
            "label": f"{sku} x7", "rule": rule}
    assert got == want, f"the SNS message was {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
