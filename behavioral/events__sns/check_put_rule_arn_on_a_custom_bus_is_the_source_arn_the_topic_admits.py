"""put-rule-arn-on-a-custom-bus-is-the-source-arn-the-topic-admits."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-arn-on-a-custom-bus-is-the-source-arn-the-topic-admits"
GROUP = "rule-arn"
SERVICES = ["events", "sns"]

_SOURCE = "sim2real.rulearn"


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


def _drain(ctx, sqs, topic_url: str, dlq_url: str, done) -> tuple[list[str], list[dict]]:
    """Bodies from the topic's queue and messages from the dead-letter queue, read until
    ``done(bodies, dead)`` holds or the bounded wait ends."""
    left = ctx.time_left()
    wait = 150.0 if left is None else max(10.0, min(150.0, left - 40.0))
    deadline = time.monotonic() + wait
    bodies: list[str] = []
    dead: list[dict] = []
    while not done(bodies, dead) and time.monotonic() < deadline:
        for url, sink in ((topic_url, bodies), (dlq_url, dead)):
            msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                                       MessageAttributeNames=["All"]).get("Messages", [])
            for m in msgs:
                sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
                sink.append(m["Body"] if sink is bodies else m)
    return bodies, dead


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:representation", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutRule on a custom bus returns a RuleArn naming the bus and the rule, every read reports
    that ARN, and it is the aws:SourceArn SNS sees: a topic admitting only that ARN delivers the
    rule's event, while a sibling rule's publish is refused into its dead-letter queue.
    """
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-arn-")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    partition = bus_arn.split(":")[1]

    rule = ctx.unique_name("sim2real-xsvc-arn-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [_SOURCE]}), Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, rule, bus), "ResourceNotFoundException"))
    expected = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{bus}/{rule}"
    assert rule_arn == expected, f"PutRule returned a RuleArn of shape {rule_arn.split(':')[-1]!r}"

    described = events.describe_rule(Name=rule, EventBusName=bus)
    assert (described["Arn"], described["EventBusName"]) == (rule_arn, bus), (
        f"DescribeRule reported Arn equal: {described['Arn'] == rule_arn}, "
        f"bus {described['EventBusName']!r}"
    )
    listed = [r["Arn"] for page in events.get_paginator("list_rules").paginate(
        EventBusName=bus, NamePrefix=rule) for r in page["Rules"]]
    assert listed == [rule_arn], f"ListRules on the bus gave {len(listed)} ARNs, none or others"

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-arn-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sns:Publish", "Resource": topic,
                       "Condition": {"StringEquals": {"aws:SourceArn": rule_arn}}}]}))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-arn-"),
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

    dlq_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-arn-dlq-"),
                               tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url,
                                       AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sibling = ctx.unique_name("sim2real-xsvc-arn-sib-")
    sibling_arn = events.put_rule(Name=sibling, EventBusName=bus,
                                  EventPattern=json.dumps({"source": [_SOURCE]}),
                                  Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, sibling, bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": sibling_arn}}}]})})

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "topic", "Arn": topic,
        "InputTransformer": {"InputPathsMap": {"mark": "$.detail.mark"},
                             "InputTemplate": '"published for <mark>"'}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    put = events.put_targets(Rule=sibling, EventBusName=bus, Targets=[{
        "Id": "topic", "Arn": topic,
        "DeadLetterConfig": {"Arn": dlq_arn},
        "RetryPolicy": {"MaximumRetryAttempts": 0},
        "InputTransformer": {"InputPathsMap": {"mark": "$.detail.mark"},
                             "InputTemplate": '"sibling sent <mark>"'}}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntries']!r}"
    by_target = events.list_rule_names_by_target(TargetArn=topic, EventBusName=bus)["RuleNames"]
    assert sorted(by_target) == sorted([rule, sibling]), (
        f"ListRuleNamesByTarget for the topic gave {len(by_target)} rule names, not both rules"
    )

    mark = ctx.unique_name("m")
    sent = events.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE, "DetailType": "arn",
                                       "Detail": json.dumps({"mark": mark})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    bodies, dead = _drain(ctx, sqs, url, dlq_url, lambda b, d: bool(b) and bool(d))
    assert dead, "the sibling rule's refused publish never reached its dead-letter queue"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    assert (attrs.get("RULE_ARN"), attrs.get("TARGET_ARN")) == (sibling_arn, topic), (
        f"the dead-letter message names the sibling rule: {attrs.get('RULE_ARN') == sibling_arn}, "
        f"the topic: {attrs.get('TARGET_ARN') == topic}"
    )
    assert attrs.get("ERROR_CODE") == "NO_PERMISSIONS", (
        f"the sibling's refused publish carries ERROR_CODE {attrs.get('ERROR_CODE')!r}"
    )
    assert mark in dead[0]["Body"], "the dead-letter message does not carry the sibling's event"
    assert bodies == [f'"published for {mark}"'], (
        f"a topic admitting only the returned RuleArn as SourceArn delivered {bodies!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
