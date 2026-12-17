"""fifo-dedup-id-equal-to-the-body-sha256-collides-with-a-content-deduplicated-publish."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-dedup-id-equal-to-the-body-sha256-collides-with-a-content-deduplicated-publish"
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


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _content_dedup_topic(ctx, sns) -> str:
    name = ctx.unique_name("sim2real-sns-hash-") + ".fifo"
    arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": "fifo-body-hash"}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _subscribed_fifo_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """Create a FIFO queue only this topic may send to, subscribe it and wait for confirmation."""
    name = ctx.unique_name("sim2real-sns-hash-q-") + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"},
                           tags={"sim2real": "fifo-body-hash"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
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
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    deadline = time.monotonic() + 60
    while sns.get_subscription_attributes(
            SubscriptionArn=sub_arn)["Attributes"].get("PendingConfirmation") != "false":
        if time.monotonic() > deadline:
            raise AssertionError("the queue subscription stayed pending for 60 s")
        time.sleep(1)
    return url


def _drain(sqs, url: str, stop_body: str, budget_s: float = 120.0) -> list:
    """``(body, dedup id)`` of each delivery in receive order, through the ``stop_body`` one."""
    got: list = []
    deadline = time.monotonic() + budget_s
    while stop_body not in [b for b, _ in got]:
        if time.monotonic() > deadline:
            raise AssertionError(f"no delivery of {stop_body!r} within {budget_s}s; got {got!r}")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                     AttributeNames=["MessageDeduplicationId"]).get("Messages", []):
            got.append((json.loads(m["Body"])["Message"],
                        m.get("Attributes", {}).get("MessageDeduplicationId")))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Content-based deduplication keys a FIFO message by the SHA-256 of its body, so a later
    publish whose explicit MessageDeduplicationId is that hash is a duplicate and is not delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = _content_dedup_topic(ctx, sns)
    url = _subscribed_fifo_queue(ctx, sns, sqs, topic_arn)

    seed = ctx.unique_name("sim2real-hash-")
    hashed_body = f"{seed}-hashed"
    original = sns.publish(TopicArn=topic_arn, Message=hashed_body, MessageGroupId="g")
    assert _UUID.fullmatch(original["MessageId"]) and original["SequenceNumber"].isdigit(), (
        f"the content-deduplicated publish did not answer a UUID MessageId and a decimal SequenceNumber: {original!r}"
    )

    colliding = sns.publish(TopicArn=topic_arn, Message=f"{seed}-colliding", MessageGroupId="g",
                            MessageDeduplicationId=_sha256_hex(hashed_body))
    assert colliding["MessageId"] == original["MessageId"], (
        f"an explicit id equal to the earlier body's SHA-256 minted a new message: "
        f"{original['MessageId']!r} then {colliding['MessageId']!r}"
    )

    control_body = f"{seed}-control"
    control = sns.publish(TopicArn=topic_arn, Message=control_body, MessageGroupId="g",
                          MessageDeduplicationId=_sha256_hex(f"{seed}-never-sent"))
    assert control["MessageId"] != original["MessageId"], (
        "an explicit id hashing a body never sent was collapsed onto the earlier message"
    )

    delivered = _drain(sqs, url, control_body)
    assert delivered == [
        (hashed_body, _sha256_hex(hashed_body)),
        (control_body, _sha256_hex(f"{seed}-never-sent")),
    ], (
        f"expected the hashed body under its SHA-256 id and then the control, got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
