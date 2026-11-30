"""fifo-topic-delivers-a-group-in-publish-order-with-its-dedup-ids-and-drops-the-repeat."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-delivers-a-group-in-publish-order-with-its-dedup-ids-and-drops-the-repeat"
GROUP = "fifo-delivery"
SERVICES = ["sns", "sqs"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _fifo_queue_for(ctx, name: str, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue whose policy admits only ``topic_arn``; returns (url, arn)."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=f"{name}.fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _drain_until(sqs, url: str, last_body: str, *, budget_s: float = 90.0) -> list[dict]:
    """Receive and delete in arrival order until ``last_body`` arrives; returns every message."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while not any(m["Body"] == last_body for m in seen):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{last_body!r} not delivered within {budget_s}s; got {[m['Body'] for m in seen]!r}")
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId", "MessageDeduplicationId"],
        ).get("Messages", [])
        for msg in batch:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic delivers one message group to a raw FIFO queue in publish order, carrying each
    publish's MessageGroupId and MessageDeduplicationId, and a repeat of an earlier
    deduplication id is accepted by Publish but never delivered.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-fifoorder-")

    topic_arn = sns.create_topic(
        Name=f"{name}.fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url, queue_arn = _fifo_queue_for(ctx, name, topic_arn)
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    group = ctx.unique_name("grp-")
    plan = [("first", "dedup-a"), ("second", "dedup-b"), ("repeat-of-first", "dedup-a"),
            ("third", "dedup-c")]
    sequence = []
    for body, dedup in plan:
        resp = sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId=group,
                           MessageDeduplicationId=dedup)
        sequence.append(int(resp["SequenceNumber"]))
    distinct = [sequence[0], sequence[1], sequence[3]]
    assert distinct == sorted(distinct) and len(set(distinct)) == 3, (
        f"Publish sequence numbers for distinct messages were not increasing: {sequence!r}"
    )

    # Group order makes "third" a barrier: a delivered repeat, published before it, would precede it.
    got = _drain_until(sqs, url, "third")
    delivered = [
        (m["Body"], m["Attributes"].get("MessageGroupId"), m["Attributes"].get("MessageDeduplicationId"))
        for m in got
    ]
    expected = [("first", group, "dedup-a"), ("second", group, "dedup-b"),
                ("third", group, "dedup-c")]
    assert delivered == expected, f"queue received {delivered!r}, expected {expected!r}"

    left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    assert left == [], f"messages after the group drained: {[m['Body'] for m in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
