"""number-attribute-that-does-not-parse-as-a-number-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "number-attribute-that-does-not-parse-as-a-number-rejected"
GROUP = "message-attributes"
SERVICES = ["sns"]

_LABEL = [{"Key": "sim2real", "Value": "sns-attr-number-cast"}]
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _raw_queue_subscription(ctx, sns, sqs, topic_arn: str) -> str:
    """A queue only this topic may send to, subscribed with raw delivery; returns its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sns-numcast-q-"),
                           tags={"sim2real": "sns-attr-number-cast"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub.startswith(topic_arn + ":"), f"subscription ARN {sub!r} is not under the topic"
    return url


def _bodies_until(ctx, sqs, url: str, wanted: set[str], budget_s: float = 90.0) -> dict:
    """Receive and delete until every body in ``wanted`` arrived; returns body -> message."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 30.0))
    seen: dict = {}
    while not wanted <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"still waiting for {sorted(wanted - set(seen))!r}; "
                                 f"received {sorted(seen)!r}")
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    MessageAttributeNames=["All"]).get("Messages", [])
        for msg in batch:
            seen.setdefault(msg["Body"], msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish refuses a Number attribute whose value is not a decimal number (text, hex, a
    leading space) with ParameterValueInvalid; nothing of it is delivered, 16 arrives as sent.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-sns-numcast-"),
                                 Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    url = _raw_queue_subscription(ctx, sns, sqs, topic_arn)
    marker = ctx.unique_name("sim2real-sns-numcast-m-")

    expected = "Could not cast message attribute 'weight' value to number."
    refused = []
    for i, bad in enumerate(["sixteen", "0x10", " 16"]):
        body = f"{marker}-refused-{i}"
        refused.append(body)
        got = _refusal(lambda b=body, v=bad: sns.publish(
            TopicArn=topic_arn, Message=b,
            MessageAttributes={"weight": {"DataType": "Number", "StringValue": v}}))
        assert got == ("ParameterValueInvalid", expected), (
            f"Number value {bad!r}: expected ParameterValueInvalid {expected!r}, got {got!r}")

    control = f"{marker}-accepted"
    sns.publish(TopicArn=topic_arn, Message=control, MessageAttributes={
        "weight": {"DataType": "Number", "StringValue": "16"}})
    seen = _bodies_until(ctx, sqs, url, {control})
    weight = seen[control].get("MessageAttributes", {}).get("weight")
    assert weight is not None and (weight["DataType"], weight.get("StringValue")) == (
        "Number", "16"), f"the parseable Number must arrive as Number '16', got {weight!r}"
    leaked = sorted(set(refused) & set(seen))
    assert not leaked, f"refused publishes reached the queue: {leaked!r}"
    assert set(seen) == {control}, f"the queue received unexpected bodies: {sorted(seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
