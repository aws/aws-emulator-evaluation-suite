"""topic-policy-source-arn-withholds-a-sibling-rules-delivery-until-named."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-policy-source-arn-withholds-a-sibling-rules-delivery-until-named"
GROUP = "denied"
SERVICES = ["events", "sns", "sqs"]


def _gone(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _allow_send(sqs, url: str, arn: str, service: str, source_arn: str) -> None:
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": source_arn}}}],
    })})


def _admit(sns, topic: str, rule_arns: list[str]) -> None:
    """Replace the topic policy with one letting EventBridge publish only for ``rule_arns``."""
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sns:Publish", "Resource": topic,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arns}}}],
    }))


def _received(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                              MessageAttributeNames=["All"]).get("Messages", [])
    for msg in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _texts(sqs, url: str) -> list[str]:
    return [json.loads(m["Body"])["Message"] for m in _received(sqs, url)]


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:negative-delivery", "cap:c7", "concern:negative-classes", "concern:eventing",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A topic policy scoped by aws:SourceArn to one rule lets only that rule's event through:
    a sibling rule's delivery is denied into its target DLQ until the policy names it too.
    """
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-srcarn-")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag)["EventBusArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-srcarn-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    inbox_url, inbox_arn = _queue(ctx, sqs, "sim2real-xsvc-srcarn-in-")
    _allow_send(sqs, inbox_url, inbox_arn, "sns.amazonaws.com", topic)
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=inbox_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    dlq_url, dlq_arn = _queue(ctx, sqs, "sim2real-xsvc-srcarn-dlq-")

    source = ctx.unique_name("sim2real.audit.")
    pattern = json.dumps({"source": [source]})
    rules = {}
    for label in ("named", "sibling"):
        name = ctx.unique_name(f"sim2real-xsvc-srcarn-{label}-")
        rules[label] = (name, events.put_rule(Name=name, EventBusName=bus, EventPattern=pattern,
                                              Tags=tag)["RuleArn"])
        ctx.on_cleanup(_gone(lambda n=name: events.delete_rule(Name=n, EventBusName=bus),
                             "ResourceNotFoundException"))
    _allow_send(sqs, dlq_url, dlq_arn, "events.amazonaws.com", rules["sibling"][1])
    _admit(sns, topic, [rules["named"][1]])

    for label, (name, _) in rules.items():
        target = {"Id": "topic", "Arn": topic,
                  "InputTransformer": {"InputPathsMap": {"n": "$.detail.n"},
                                       "InputTemplate": f'"{label} <n>"'}}
        if label == "sibling":
            target["DeadLetterConfig"] = {"Arn": dlq_arn}
            target["RetryPolicy"] = {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60}
        put = events.put_targets(Rule=name, EventBusName=bus, Targets=[target])
        assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
        ctx.on_cleanup(_gone(lambda n=name: events.remove_targets(Rule=n, EventBusName=bus,
                                                                  Ids=["topic"]),
                             "ResourceNotFoundException"))

    def emit(n: str) -> None:
        sent = events.put_events(Entries=[{"EventBusName": bus_arn, "Source": source,
                                           "DetailType": "Audit", "Detail": json.dumps({"n": n})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"

    first = ctx.unique_name("e-")
    emit(first)
    started = time.monotonic()
    # The sibling's failed delivery lands in its DLQ; the named rule's arrives in the inbox.
    inbox: list[str] = []
    dead: list[dict] = []
    latency = None
    timeout_s = _budget_s(ctx, 150.0, 120.0)
    deadline = started + timeout_s
    while latency is None or not dead:
        inbox.extend(_texts(sqs, inbox_url))
        dead.extend(_received(sqs, dlq_url))
        if latency is None and f'"named {first}"' in inbox:
            latency = time.monotonic() - started
        if time.monotonic() > deadline:
            if timeout_s < 150.0 and not any(t.startswith('"sibling ') for t in inbox):
                raise TimeoutError(
                    "expected the named rule's delivery and one dead letter: the run budget ended "
                    "first; not graded"
                )
            raise AssertionError(
                f"expected the named rule's delivery and one dead letter; inbox {inbox!r}, "
                f"{len(dead)} dead letter(s)")

    assert len(dead) == 1, f"one event failed once, yet {len(dead)} dead letters arrived"
    letter = dead[0]
    assert letter["Body"] == f'"sibling {first}"', (
        f"the dead letter should carry the transformed input, got {letter['Body']!r}"
    )
    attrs = {k: v["StringValue"] for k, v in letter["MessageAttributes"].items()}
    assert (attrs.get("RULE_ARN"), attrs.get("TARGET_ARN")) == (rules["sibling"][1], topic), (
        "the dead letter should name the sibling rule and the topic target; rule matches "
        f"{attrs.get('RULE_ARN') == rules['sibling'][1]!r}, target matches "
        f"{attrs.get('TARGET_ARN') == topic!r}"
    )
    denial = (
        f"User: events.amazonaws.com is not authorized to perform: SNS:Publish on resource: "
        f"{topic} because no resource-based policy allows the SNS:Publish action (Service: "
        f"AmazonSNS; Status Code: 403; Error Code: AuthorizationError; Request ID: <id>; "
        f"Proxy: null)"
    )
    got = (attrs.get("ERROR_CODE"),
           re.sub(r"Request ID: [^;)]+", "Request ID: <id>", attrs.get("ERROR_MESSAGE", "")))
    assert got == ("NO_PERMISSIONS", denial), (
        f"the dead letter's error should be ('NO_PERMISSIONS', {denial!r}), got {got!r}"
    )

    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        inbox.extend(_texts(sqs, inbox_url))
    leaked = [t for t in inbox if t.startswith('"sibling ')]
    assert leaked == [], f"the sibling rule's denied event still reached the topic: {leaked!r}"
    assert inbox == [f'"named {first}"'], f"the inbox should hold the one named delivery, got {inbox!r}"

    # Restore: naming the sibling rule too lets its next event through to the same inbox.
    _admit(sns, topic, [rules["named"][1], rules["sibling"][1]])
    for attempt in range(6):
        retry = ctx.unique_name("r-")
        emit(retry)
        wait_end = time.monotonic() + max(20.0, 3 * latency)
        while time.monotonic() < wait_end:
            if f'"sibling {retry}"' in _texts(sqs, inbox_url):
                return
        _received(sqs, dlq_url)
    raise AssertionError("the sibling rule's events never reached the topic after it was admitted")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
