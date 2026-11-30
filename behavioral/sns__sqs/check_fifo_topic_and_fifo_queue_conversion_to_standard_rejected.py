"""fifo-topic-and-fifo-queue-conversion-to-standard-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-and-fifo-queue-conversion-to-standard-rejected"
GROUP = "fifo-immutability"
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _receive_one(sqs, url: str, *, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId", "MessageDeduplicationId"],
        ).get("Messages", [])
        if batch:
            assert len(batch) == 1, f"expected one delivery, got {[m['Body'] for m in batch]!r}"
            sqs.delete_message(QueueUrl=url, ReceiptHandle=batch[0]["ReceiptHandle"])
            return batch[0]
    raise AssertionError(f"no delivery to the FIFO queue within {budget_s}s")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Neither a FIFO topic nor its FIFO queue subscriber can be turned standard: both attribute
    writes are refused while a mutable FIFO attribute updates, and the pair still demands and
    delivers a MessageGroupId afterwards.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-fifoimmut-")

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

    # Positive controls: a mutable FIFO attribute on each side accepts a write.
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="ContentBasedDeduplication",
                             AttributeValue="true")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"ContentBasedDeduplication": "true"})
    t_attrs = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    q_attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert t_attrs.get("ContentBasedDeduplication") == "true", (
        f"topic ContentBasedDeduplication reads {t_attrs.get('ContentBasedDeduplication')!r}")
    assert q_attrs.get("ContentBasedDeduplication") == "true", (
        f"queue ContentBasedDeduplication reads {q_attrs.get('ContentBasedDeduplication')!r}")

    topic_refusal = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="FifoTopic", AttributeValue="false"))
    assert topic_refusal == (
        "InvalidParameter", "Invalid parameter: FifoTopic: Modifying topic type is not supported",
    ), (
        f"turning the FIFO topic standard answered {topic_refusal!r}")
    queue_refusal = _refusal(lambda: sqs.set_queue_attributes(
        QueueUrl=url, Attributes={"FifoQueue": "false"}))
    assert queue_refusal == (
        "InvalidAttributeValue",
        "Invalid value for the parameter FifoQueue. Reason: Modifying queue type is not supported.",
    ), f"turning the FIFO queue standard answered {queue_refusal!r}"

    t_after = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]
    q_after = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert t_after.get("FifoTopic") == "true", f"topic FifoTopic now {t_after.get('FifoTopic')!r}"
    assert q_after.get("FifoQueue") == "true", f"queue FifoQueue now {q_after.get('FifoQueue')!r}"

    # The topic still behaves as FIFO: a publish without a group is refused ...
    no_group = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message="no group"))
    assert no_group == (
        "InvalidParameter",
        "Invalid parameter: The MessageGroupId parameter is required for FIFO topics",
    ), f"publish without MessageGroupId answered {no_group!r}"
    # ... and a grouped one, deduplicated by content, reaches the queue with its group.
    group = ctx.unique_name("grp-")
    sns.publish(TopicArn=topic_arn, Message="grouped", MessageGroupId=group)
    msg = _receive_one(sqs, url)
    assert msg["Body"] == "grouped", f"queue received {msg['Body']!r}, expected the grouped publish"
    assert msg["Attributes"].get("MessageGroupId") == group, (
        f"delivered MessageGroupId {msg['Attributes'].get('MessageGroupId')!r}, expected {group!r}")
    assert msg["Attributes"].get("MessageDeduplicationId"), (
        f"delivered message carries no MessageDeduplicationId: {msg['Attributes']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
