"""fifo-content-hash-ignores-message-attributes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-content-hash-ignores-message-attributes"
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


def _wire(ctx, sns, sqs):
    """Content-deduplicated FIFO topic fanned to one confirmed FIFO queue; returns both handles."""
    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-attrhash-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": "content-hash-attributes"}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sns-attrhash-q-") + ".fifo",
        Attributes={"FifoQueue": "true"}, tags={"sim2real": "content-hash-attributes"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    deadline = time.monotonic() + 60
    while sns.get_subscription_attributes(
            SubscriptionArn=sub)["Attributes"].get("PendingConfirmation") != "false":
        if time.monotonic() > deadline:
            raise AssertionError("the FIFO queue subscription did not confirm in 60 s")
        time.sleep(1)
    return topic, queue_url


def _envelopes(sqs, queue_url: str, final_body: str) -> list:
    """Delivered notification envelopes, in receive order, through the one carrying ``final_body``."""
    envs: list = []
    deadline = time.monotonic() + 120
    while not envs or envs[-1]["Message"] != final_body:
        if time.monotonic() > deadline:
            raise AssertionError(f"{final_body!r} did not arrive in 120 s; got {envs!r}")
        for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            envs.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
    return envs


def _attr(value: str) -> dict:
    return {"variant": {"DataType": "String", "StringValue": value}}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Content-based deduplication hashes only the message body: a repeat of a body carrying other
    message attributes is the same message, delivered once with the first publish's attributes.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic, queue_url = _wire(ctx, sns, sqs)

    body = ctx.unique_name("sim2real-attrhash-body-")
    first = sns.publish(TopicArn=topic, Message=body, MessageGroupId="g",
                        MessageAttributes=_attr("blue"))
    assert _UUID.fullmatch(first["MessageId"]) and first["SequenceNumber"].isdigit(), (
        f"the first publish did not answer a UUID MessageId and a decimal SequenceNumber: {first!r}"
    )
    repeat = sns.publish(TopicArn=topic, Message=body, MessageGroupId="g",
                         MessageAttributes=_attr("green"))
    assert (repeat["MessageId"], repeat["SequenceNumber"]) == (
        first["MessageId"], first["SequenceNumber"]), (
        f"changing only the attributes made a new message: {first!r} then {repeat!r}"
    )

    final_body = body + "-final"
    final = sns.publish(TopicArn=topic, Message=final_body, MessageGroupId="g",
                        MessageAttributes=_attr("blue"))
    assert final["MessageId"] != first["MessageId"], (
        "a different body under the same attributes was collapsed onto the first message"
    )

    seen = [(e["Message"], e["MessageAttributes"]["variant"]["Value"], e["MessageId"])
            for e in _envelopes(sqs, queue_url, final_body)]
    assert seen == [(body, "blue", first["MessageId"]), (final_body, "blue", final["MessageId"])], (
        f"expected the body once with its first attributes, then the final body; got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
