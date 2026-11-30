"""topic-raised-to-one-mib-delivers-a-large-payload-intact."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-raised-to-one-mib-delivers-a-large-payload-intact"
GROUP = "message-size"
SERVICES = ["sns", "sqs"]

ONE_MIB = 1024 * 1024
PAYLOAD_BYTES = 700 * 1024


def _guarded(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _payload(seed: str, size: int) -> str:
    """Deterministic printable text of ``size`` bytes, chained hex digests of ``seed``."""
    parts, block = [], seed.encode()
    total = 0
    while total < size:
        block = hashlib.sha256(block).hexdigest().encode()
        parts.append(block.decode())
        total += len(block)
    return "".join(parts)[:size]


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing",
    "plane:data", "dp:api",
)
def run(ctx) -> None:
    """A topic whose MaximumMessageSize is raised to 1 MiB accepts a payload above the 256 KiB
    default and delivers it to its SQS subscriber byte for byte.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-large-"),
        Attributes={"MaximumMessageSize": str(ONE_MIB)},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_guarded(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    size = sns.get_topic_attributes(TopicArn=topic)["Attributes"].get("MaximumMessageSize")
    assert size == str(ONE_MIB), f"MaximumMessageSize read back as {size!r}, expected {ONE_MIB}"

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-large-"),
        Attributes={"MaximumMessageSize": str(ONE_MIB)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_guarded(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})
    sub = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_guarded(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    body = _payload(CHECK, PAYLOAD_BYTES)
    sns.publish(TopicArn=topic, Message=body)

    deadline = time.monotonic() + 120
    received = []
    while not received:
        assert time.monotonic() < deadline, "the large payload never reached the queue in 120s"
        received = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
    got = received[0]["Body"]
    sqs.delete_message(QueueUrl=url, ReceiptHandle=received[0]["ReceiptHandle"])

    assert len(got.encode()) == PAYLOAD_BYTES, f"delivered {len(got.encode())} bytes, published {PAYLOAD_BYTES}"
    assert got == body, "the delivered body differs from the published payload"
    want_md5 = hashlib.md5(body.encode()).hexdigest()
    assert received[0]["MD5OfBody"] == want_md5, (
        f"MD5OfBody {received[0]['MD5OfBody']!r} is not the payload's digest {want_md5!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
