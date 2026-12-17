"""fifo-content-based-dedup-id-is-the-sha256-of-the-body."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-content-based-dedup-id-is-the-sha256-of-the-body"
GROUP = "fifo-topic"
SERVICES = ["sns"]

_TAG = "fifo-content-dedup-sha256"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_topic(ctx, sns, name: str) -> str:
    """A FIFO topic with content-based deduplication switched on."""
    arn = sns.create_topic(
        Name=name,
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


def _make_queue(ctx, sqs, name: str, topic_arn: str) -> tuple[str, str]:
    """A FIFO queue that admits SendMessage only from ``topic_arn``; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": _TAG}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, qarn


def _subscribe_raw(ctx, sns, topic_arn: str, queue_arn: str) -> None:
    """Subscribe the queue with raw delivery and wait until the subscription is confirmed."""
    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    state = None
    for _ in range(30):
        state = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"].get(
            "PendingConfirmation")
        if state == "false":
            return
        time.sleep(1)
    raise AssertionError(f"queue subscription still PendingConfirmation={state!r} after 30 reads")


def _collect_until(sqs, url: str, last_body: str, budget_s: float = 120.0) -> list[tuple]:
    """(body, dedup id) of every message received before ``last_body``, in receive order."""
    got: list[tuple] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageDeduplicationId"],
        ).get("Messages", [])
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            if m["Body"] == last_body:
                return got
            got.append((m["Body"], m.get("Attributes", {}).get("MessageDeduplicationId")))
    raise AssertionError(f"closing message never reached the queue in {budget_s}s; got {got!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A content-deduplicated FIFO publish is delivered under the SHA-256 hex digest of its body,
    and a later publish naming that digest as its MessageDeduplicationId is a duplicate.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-snsdedupsha-")
    topic = _make_topic(ctx, sns, base + ".fifo")
    url, qarn = _make_queue(ctx, sqs, base + "-q.fifo", topic)
    _subscribe_raw(ctx, sns, topic, qarn)

    group = "orders"
    hashed_body = "order " + base + " placed"
    digest = hashlib.sha256(hashed_body.encode("utf-8")).hexdigest()
    sns.publish(TopicArn=topic, Message=hashed_body, MessageGroupId=group)
    sns.publish(TopicArn=topic, Message="reuses the digest", MessageGroupId=group,
                MessageDeduplicationId=digest)
    sns.publish(TopicArn=topic, Message="fresh id", MessageGroupId=group,
                MessageDeduplicationId=base + "-fresh")

    closing = "closing " + base
    sns.publish(TopicArn=topic, Message=closing, MessageGroupId=group,
                MessageDeduplicationId=base + "-closing")
    delivered = _collect_until(sqs, url, closing)

    assert delivered == [(hashed_body, digest), ("fresh id", base + "-fresh")], (
        f"expected the body under its SHA-256 digest {digest!r}, the digest reuse withheld and "
        f"the fresh id delivered; the queue got {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
