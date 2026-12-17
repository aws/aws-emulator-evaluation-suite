"""fifo-content-based-dedup-hashes-only-the-body-and-an-explicit-id-overrides-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-content-based-dedup-hashes-only-the-body-and-an-explicit-id-overrides-it"
GROUP = "fifo-deduplication"
SERVICES = ["sns"]

_GROUP_ID = "orders"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _attr(value: str) -> dict:
    return {"variant": {"DataType": "String", "StringValue": value}}


def _receive_through(sqs, url: str, last: str, budget_s: float = 120.0) -> list[tuple[str, str]]:
    """(body, variant attribute) of every delivery, in queue order, up to and including ``last``."""
    start = time.monotonic()
    got: list[tuple[str, str]] = []
    while True:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   MessageAttributeNames=["All"])
        for m in resp.get("Messages", []):
            variant = m.get("MessageAttributes", {}).get("variant", {}).get("StringValue", "")
            got.append((m["Body"], variant))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if any(body == last for body, _ in got):
            return got
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{last!r} never arrived within {budget_s}s; received {got!r}")


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With ContentBasedDeduplication, a repeat body is withheld even with other attributes, an
    explicit MessageDeduplicationId overrides the hash, and a reused explicit id withholds a new body.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-sns-cbd-q-") + ".fifo"
    url = sqs.create_queue(QueueName=queue, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = ctx.unique_name("sim2real-sns-cbd-t-") + ".fifo"
    topic_arn = sns.create_topic(
        Name=topic,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    first = ctx.unique_name("body-first-")
    second = ctx.unique_name("body-second-")
    closing = ctx.unique_name("body-closing-")
    explicit_id = ctx.unique_name("explicit-id-")
    sends = [
        ("hashed first body", {"Message": first, "MessageAttributes": _attr("one")}),
        ("same body, other attributes", {"Message": first, "MessageAttributes": _attr("two")}),
        ("same body, explicit id", {"Message": first, "MessageAttributes": _attr("three"),
                                    "MessageDeduplicationId": explicit_id}),
        ("new body, reused explicit id", {"Message": second, "MessageAttributes": _attr("four"),
                                          "MessageDeduplicationId": explicit_id}),
        ("new body, hashed", {"Message": second, "MessageAttributes": _attr("five")}),
        ("closing body", {"Message": closing, "MessageAttributes": _attr("six")}),
    ]
    for label, extra in sends:
        resp = sns.publish(TopicArn=topic_arn, MessageGroupId=_GROUP_ID, **extra)
        message_id = resp.get("MessageId", "")
        sequence = resp.get("SequenceNumber", "")
        assert _UUID.fullmatch(message_id) and sequence.isdigit(), (
            f"{label}: a FIFO publish, duplicate or not, must be accepted with a UUID MessageId "
            f"and a decimal SequenceNumber, got {message_id!r} and {sequence!r}"
        )

    # One message group arrives in publish order, so the closing body bounds every earlier one.
    delivered = _receive_through(sqs, url, closing)
    expected = [(first, "one"), (first, "three"), (second, "five"), (closing, "six")]
    assert delivered == expected, (
        f"deliveries must be the first hashed body, its explicit-id repeat, the hashed new body "
        f"and the closing body; expected variants one/three/five/six, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
