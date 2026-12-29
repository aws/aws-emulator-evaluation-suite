"""message-structure-is-honoured-only-as-lowercase-json."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-structure-is-honoured-only-as-lowercase-json"
GROUP = "publish"
SERVICES = ["sns"]

_PER_PROTOCOL = {"default": "fallback-text", "sqs": "queue-text"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Publish to be refused, it was accepted: {answer!r}")


def _subscribed_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """URL of a new queue that only this topic may send to, subscribed with envelopes kept."""
    name = ctx.unique_name("sim2real-msgstruct-q-")
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue must return the queue URL ending in /{ctx.account}/{name}, got {url!r}")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", queue_arn), (
        f"QueueArn must name the queue {name!r} in this region and account, got {queue_arn!r}")
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID.pattern}", sub_arn), (
        f"Subscribe must return the topic ARN followed by a subscription UUID, got {sub_arn!r}")
    return url


def _bodies_by_message_id(sqs, url: str, wanted: set, budget_s: float) -> dict:
    """MessageId -> set of delivered Message values, read until every wanted id has arrived."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while not wanted <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected {len(wanted)} notifications within {budget_s:.0f}s, "
                f"{len(wanted & set(seen))} arrived")
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            envelope = json.loads(msg["Body"])
            seen.setdefault(envelope["MessageId"], set()).add(envelope["Message"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Only MessageStructure "json" selects a per-protocol body; "JSON" and "xml" deliver the
    Message text as sent. "json" and "JSON" both refuse a body that is not JSON; "xml" does not.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic = ctx.unique_name("sim2real-msgstruct-")
    topic_arn = sns.create_topic(Name=topic)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic)}", topic_arn), (
        f"CreateTopic must return the ARN of topic {topic!r} in this region and account, "
        f"got {topic_arn!r}")
    url = _subscribed_queue(ctx, sns, sqs, topic_arn)

    body = json.dumps(_PER_PROTOCOL)
    sent = {}
    for structure in ("json", "JSON", "xml"):
        sent[structure] = sns.publish(TopicArn=topic_arn, Message=body,
                                      MessageStructure=structure)["MessageId"]
        assert _UUID.fullmatch(sent[structure]), (
            f"Publish with MessageStructure {structure!r} must return a UUID MessageId, "
            f"got {sent[structure]!r}")
    assert len(set(sent.values())) == 3, (
        f"each of the three publishes must return its own MessageId, got {sent!r}")

    left = ctx.time_left()
    left = 300.0 if left is None else left
    delivered = _bodies_by_message_id(sqs, url, set(sent.values()), min(120.0, left / 2))

    got = delivered[sent["json"]]
    assert got == {"queue-text"}, (
        f"MessageStructure 'json' must deliver the sqs key's value 'queue-text' to an SQS "
        f"subscriber, got {got!r}")
    for structure in ("JSON", "xml"):
        got = delivered[sent[structure]]
        assert got == {body}, (
            f"MessageStructure {structure!r} must deliver the Message text unchanged "
            f"({body!r}), got {got!r}")

    plain = "not a json document"
    for structure in ("json", "JSON"):
        code, message = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=plain,
                                                     MessageStructure=structure))
        assert (code, message) == (
            "InvalidParameter",
            "Invalid parameter: Message Structure - JSON message body failed to parse"), (
            f"MessageStructure {structure!r} with a non-JSON body must be refused as "
            f"InvalidParameter with the parse message, got {(code, message)!r}")

    accepted = sns.publish(TopicArn=topic_arn, Message=plain,
                           MessageStructure="xml")["MessageId"]
    assert _UUID.fullmatch(accepted) and accepted not in sent.values(), (
        f"the accepted 'xml' publish must return a new UUID MessageId, got {accepted!r}")
    got = _bodies_by_message_id(sqs, url, {accepted}, min(120.0, left / 2))[accepted]
    assert got == {plain}, (
        f"MessageStructure 'xml' with a non-JSON body must be accepted and delivered as "
        f"{plain!r}, got {got!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
