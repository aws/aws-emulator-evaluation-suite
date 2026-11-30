"""fifo-topic-envelope-at-the-fifo-queue-carries-the-publish-sequence-number."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-envelope-at-the-fifo-queue-carries-the-publish-sequence-number"
GROUP = "sns-fifo-envelope"
SERVICES = ["sns", "sqs"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SEQUENCE = re.compile(r"\d{20,}")


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _collect(sqs, url: str, count: int, budget_s: float) -> list[dict]:
    """Receive and delete messages from ``url`` until ``count`` have arrived, in arrival order."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while len(seen) < count and time.monotonic() < deadline:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", []):
            seen.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    assert len(seen) == count, f"expected {count} deliveries in {budget_s:.0f}s, got {len(seen)}"
    return seen


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each notification a FIFO topic delivers to a FIFO queue carries the MessageId and the
    SequenceNumber that Publish returned, its attributes, and the publish's message group.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-delivery.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    base = ctx.unique_name("sim2real-xsvc-env-")
    topic_arn = sns.create_topic(
        Name=base + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": "sns-fifo-envelope"}],
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    queue_url = sqs.create_queue(
        QueueName=base + "-q.fifo", Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    published = []
    for body, region in (("picked", "north"), ("packed", "south")):
        resp = sns.publish(
            TopicArn=topic_arn, Message=body, MessageGroupId="warehouse",
            MessageAttributes={"region": {"DataType": "String", "StringValue": region}},
        )
        assert UUID.fullmatch(resp.get("MessageId", "")), (
            f"Publish MessageId {resp.get('MessageId')!r} for {body!r} is not a lowercase UUID"
        )
        assert SEQUENCE.fullmatch(resp.get("SequenceNumber", "")), (
            f"Publish SequenceNumber {resp.get('SequenceNumber')!r} for {body!r} is not 20+ digits"
        )
        published.append((body, region, resp))
    assert published[0][2]["MessageId"] != published[1][2]["MessageId"], (
        "two publishes returned the same MessageId"
    )

    seen = _collect(sqs, queue_url, 2, 120.0)
    envelopes = [json.loads(m["Body"]) for m in seen]
    for (body, region, resp), env, msg in zip(published, envelopes, seen):
        assert env.get("Type") == "Notification", f"envelope Type {env.get('Type')!r}"
        assert env.get("TopicArn") == topic_arn, "envelope TopicArn is not the publishing topic"
        assert env.get("Message") == body, f"envelope Message {env.get('Message')!r}, expected {body!r}"
        assert env.get("MessageId") == resp["MessageId"], (
            f"envelope MessageId differs from the Publish response for {body!r}"
        )
        assert env.get("SequenceNumber") == resp["SequenceNumber"], (
            f"envelope SequenceNumber {env.get('SequenceNumber')!r} != published "
            f"{resp['SequenceNumber']!r} for {body!r}"
        )
        attrs = env.get("MessageAttributes", {})
        assert attrs == {"region": {"Type": "String", "Value": region}}, (
            f"envelope MessageAttributes {attrs!r} for {body!r}"
        )
        group = msg["Attributes"].get("MessageGroupId")
        assert group == "warehouse", f"queue message group {group!r}, expected 'warehouse'"

    first_seq, second_seq = (int(resp["SequenceNumber"]) for _, _, resp in published)
    assert first_seq < second_seq, (
        f"sequence numbers {first_seq} then {second_seq} do not increase within the group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
