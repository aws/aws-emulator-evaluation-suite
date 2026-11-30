"""fifo-topic-standard-queue-subscriber-gets-no-message-group-id."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-standard-queue-subscriber-gets-no-message-group-id"
GROUP = "fifo-fanout"
SERVICES = ["sns", "sqs"]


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


def _queue_for(ctx, sqs, topic_arn: str, fifo: bool) -> tuple[str, str]:
    """A queue of the given kind whose policy lets only ``topic_arn`` send to it."""
    name = ctx.unique_name("sim2real-xsvc-grpid-q-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    return url, arn


def _first_message(sqs, url: str, kind: str) -> dict:
    """The first message the queue hands out, with every system attribute, within 90 s."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10,
                                   AttributeNames=["All"]).get("Messages", [])
        if msgs:
            return msgs[0]
    raise AssertionError(f"no message reached the {kind} queue within 90 s")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One FIFO-topic publish reaches a FIFO queue carrying its MessageGroupId, and reaches a
    standard queue subscribed to the same topic with the same body but no MessageGroupId.
    """
    sns, sqs = ctx.client("sns"), ctx.client("sqs")
    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-grpid-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    fifo_url, fifo_arn = _queue_for(ctx, sqs, topic, fifo=True)
    std_url, std_arn = _queue_for(ctx, sqs, topic, fifo=False)
    for arn in (fifo_arn, std_arn):
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    group = f"orders-{uuid.uuid4().hex[:12]}"
    payload = f"grouped-{uuid.uuid4()}"
    sns.publish(TopicArn=topic, Message=payload, MessageGroupId=group)

    fifo_msg = _first_message(sqs, fifo_url, "FIFO")
    fifo_seen = (fifo_msg["Body"], fifo_msg.get("Attributes", {}).get("MessageGroupId"))
    assert fifo_seen == (payload, group), (
        f"the FIFO queue got (body, MessageGroupId) {fifo_seen!r}, expected {(payload, group)!r}"
    )

    std_msg = _first_message(sqs, std_url, "standard")
    assert std_msg["Body"] == payload, f"the standard queue got body {std_msg['Body']!r}"
    std_attrs = std_msg.get("Attributes", {})
    assert "SentTimestamp" in std_attrs, (
        f"the standard queue returned no system attributes for All: {sorted(std_attrs)!r}"
    )
    assert "MessageGroupId" not in std_attrs, (
        f"the standard queue message carries MessageGroupId {std_attrs.get('MessageGroupId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
