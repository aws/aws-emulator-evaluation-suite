"""put-targets-batch-with-one-invalid-input-path-is-rejected-whole."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-batch-with-one-invalid-input-path-is-rejected-whole"
GROUP = "transform"
SERVICES = ["events", "sns"]

_SOURCE = "sim2real.atomic"
_GOOD = {"InputPathsMap": {"n": "$.detail.n"}, "InputTemplate": '"good <n>"'}
# The same map with its JSON path missing the leading "$".
_BAD = {"InputPathsMap": {"n": "detail.n"}, "InputTemplate": '"bad <n>"'}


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _bodies(ctx, sqs, url: str, want: int) -> list[str]:
    """Raw bodies read off the queue until ``want`` arrived or the wait ends."""
    left = ctx.time_left()
    wait = 150.0 if left is None else max(10.0, min(150.0, left - 40.0))
    got: list[str] = []
    deadline = time.monotonic() + wait
    while len(got) < want and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            got.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes", "plane:control",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PutTargets refuses a whole batch when one entry's InputTransformer path is not a JSON path:
    the valid sibling is not added either, and alone it is accepted and publishes to its topic.
    """
    events = ctx.client("events")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-whole-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-whole-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus,
                               EventPattern=json.dumps({"source": [_SOURCE]}), Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, rule, bus), "ResourceNotFoundException"))

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-whole-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sns:Publish", "Resource": topic,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-whole-"),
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

    good = {"Id": "good", "Arn": topic, "InputTransformer": _GOOD}
    bad = {"Id": "bad", "Arn": topic, "InputTransformer": _BAD}
    got = _refusal(lambda: events.put_targets(Rule=rule, EventBusName=bus, Targets=[good, bad]))
    assert got == ("ValidationException", "InputPath for target bad is invalid."), (
        f"a batch holding one path without '$' was answered {got!r}"
    )
    after = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert after == [], f"the refused batch still left targets {[t['Id'] for t in after]!r}"

    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[good])
    assert (put["FailedEntryCount"], put["FailedEntries"]) == (0, []), (
        f"the valid entry alone was answered {put!r}"
    )
    stored = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
    assert [(t["Id"], t["InputTransformer"]) for t in stored] == [("good", _GOOD)], (
        f"after the valid entry alone the rule lists {stored!r}"
    )

    n = ctx.unique_name("n")
    sent = events.put_events(Entries=[{"EventBusName": bus, "Source": _SOURCE, "DetailType": "whole",
                                       "Detail": json.dumps({"n": n})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
    bodies = _bodies(ctx, sqs, url, 1)
    assert bodies == [f'"good {n}"'], f"the topic's subscriber received {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
