"""fifo-content-hash-ignores-the-subject-so-a-resubjected-body-reaches-the-queue-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-content-hash-ignores-the-subject-so-a-resubjected-body-reaches-the-queue-once"
GROUP = "fifo"
SERVICES = ["sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_admitting(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue whose policy lets ``topic_arn`` deliver; returns (url, arn)."""
    qname = ctx.unique_name("sim2real-xsvc-subjq-") + ".fifo"
    url = sqs.create_queue(
        QueueName=qname,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", qarn
    ), f"queue ARN {qarn!r} does not name the queue just created"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    return url, qarn


def _envelopes_until(ctx, sqs, url: str, last_message: str) -> list[dict]:
    """SNS envelopes received (and deleted) until one carries ``last_message``."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    envelopes: list[dict] = []
    while not any(e.get("Message") == last_message for e in envelopes):
        if time.monotonic() > deadline:
            raise AssertionError(f"{last_message!r} never reached the queue; got {envelopes!r}")
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            envelopes.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return envelopes


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a FIFO topic with content-based deduplication, a repeat of a body under a new Subject is
    a duplicate: the FIFO queue gets one envelope, with the first Subject, then the next body.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    tname = ctx.unique_name("sim2real-xsvc-subj-") + ".fifo"
    topic_arn = sns.create_topic(
        Name=tname,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tname)}", topic_arn
    ), f"topic ARN {topic_arn!r} does not name the topic just created"

    url, qarn = _queue_admitting(ctx, sqs, topic_arn)
    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=qarn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert sub.startswith(topic_arn + ":"), f"subscription ARN {sub!r} is not under the topic"

    body = json.dumps({"shipment": "dispatched", "check": CHECK})
    follow_up = json.dumps({"shipment": "delivered", "check": CHECK})
    sends = [
        (body, "Shipment dispatched"),
        (body, "Shipment dispatched again"),
        (follow_up, "Shipment delivered"),
    ]
    for message, subject in sends:
        sns.publish(TopicArn=topic_arn, Message=message, Subject=subject, MessageGroupId="parcel")

    envelopes = _envelopes_until(ctx, sqs, url, follow_up)
    seen = [(e.get("Message"), e.get("Subject")) for e in envelopes]
    assert seen == [(body, "Shipment dispatched"), (follow_up, "Shipment delivered")], (
        f"the resubjected repeat should be dropped as a duplicate; the queue saw {seen!r}"
    )
    assert all(e.get("TopicArn") == topic_arn for e in envelopes), (
        f"every envelope should name the topic, got {[e.get('TopicArn') for e in envelopes]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
