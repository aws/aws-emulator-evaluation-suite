"""fifo-explicit-dedup-id-overrides-the-content-hash."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-explicit-dedup-id-overrides-the-content-hash"
GROUP = "fifo-deduplication"
SERVICES = ["sns"]
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fifo_topic(ctx, sns) -> str:
    name = ctx.unique_name("sim2real-sns-cbdovr-") + ".fifo"
    arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _fifo_queue(ctx, sqs, topic_arn: str):
    """A FIFO queue whose policy admits deliveries from this topic only."""
    name = ctx.unique_name("sim2real-sns-cbdovr-q-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, sns, topic_arn: str, queue_arn: str) -> None:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    deadline = time.monotonic() + 60
    while True:
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
        if attrs.get("PendingConfirmation") == "false":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"queue subscription never confirmed: {attrs!r}")
        time.sleep(1)


def _bodies_until(sqs, url: str, last: str, budget_s: float = 120.0) -> list:
    """Every notification body the queue yields, in order, through the one equal to ``last``."""
    seen: list = []
    deadline = time.monotonic() + budget_s
    while last not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"{last!r} never reached the queue; got {seen!r}")
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in resp.get("Messages", []):
            seen.append(json.loads(msg["Body"])["Message"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a content-deduplicated FIFO topic an explicit MessageDeduplicationId replaces the body
    hash: one body sent under two ids is delivered twice, and a repeat of the first id is withheld.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = _fifo_topic(ctx, sns)
    url, queue_arn = _fifo_queue(ctx, sqs, topic_arn)
    _subscribe(ctx, sns, topic_arn, queue_arn)

    token = ctx.unique_name("sim2real-ovr-")
    body = f"{token}-same-body"
    group = "orders"

    first = sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId=group,
                        MessageDeduplicationId=f"{token}-id-one")
    assert _UUID.fullmatch(first["MessageId"]) and first["SequenceNumber"].isdigit(), (
        f"the first publish did not answer a UUID MessageId and a decimal SequenceNumber: {first!r}"
    )
    second = sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId=group,
                         MessageDeduplicationId=f"{token}-id-two")
    assert second["MessageId"] != first["MessageId"], (
        f"the same body under a second explicit id was collapsed onto the first message: "
        f"{first['MessageId']!r} then {second['MessageId']!r}"
    )
    assert int(second["SequenceNumber"]) > int(first["SequenceNumber"]), (
        f"the second id did not advance the group's sequence: "
        f"{first['SequenceNumber']!r} then {second['SequenceNumber']!r}"
    )

    repeat = sns.publish(TopicArn=topic_arn, Message=f"{token}-other-body", MessageGroupId=group,
                         MessageDeduplicationId=f"{token}-id-one")
    assert (repeat["MessageId"], repeat["SequenceNumber"]) == (
        first["MessageId"], first["SequenceNumber"]), (
        f"a new body reusing the first explicit id was not answered as its duplicate: "
        f"{repeat!r} against {first!r}"
    )

    sentinel = f"{token}-sentinel"
    sns.publish(TopicArn=topic_arn, Message=sentinel, MessageGroupId=group)

    delivered = _bodies_until(sqs, url, sentinel)
    assert delivered == [body, body, sentinel], (
        f"expected the shared body twice and then the sentinel, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
