"""fifo-topic-deduplication-withholds-the-duplicate-from-a-standard-queue."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-deduplication-withholds-the-duplicate-from-a-standard-queue"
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


def _subscribed_queue(ctx, sns, sqs, topic_arn: str, fifo: bool) -> str:
    """A raw-delivery queue subscription of ``topic_arn``; its policy admits only that topic."""
    name = ctx.unique_name("sim2real-xsvc-dedupstd-q-") + (".fifo" if fifo else "")
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"} if fifo else {},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return url


def _drain(sqs, url: str) -> list[str]:
    """Bodies of whatever one short receive hands out, deleting each."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _collect_until(sqs, url: str, want: set[str], budget_s: float = 120.0):
    """(seconds, bodies) once every body in ``want`` has arrived; raises at the budget."""
    start = time.monotonic()
    bodies: list[str] = []
    while not want <= set(bodies):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"after {budget_s} s the queue held {bodies!r}, missing "
                                 f"{sorted(want - set(bodies))!r}")
        bodies.extend(_drain(sqs, url))
    return time.monotonic() - start, bodies


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic drops a second publish that reuses a deduplication ID, so a standard queue
    subscriber never receives it, while both messages with distinct IDs arrive there and in a FIFO twin.
    """
    sns, sqs = ctx.client("sns"), ctx.client("sqs")
    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-dedupstd-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    fifo_url = _subscribed_queue(ctx, sns, sqs, topic, fifo=True)
    std_url = _subscribed_queue(ctx, sns, sqs, topic, fifo=False)

    tag = uuid.uuid4().hex[:12]
    first, duplicate, last = f"first-{tag}", f"duplicate-{tag}", f"last-{tag}"
    reused = f"dedup-{tag}"
    for body, dedup in ((first, reused), (duplicate, reused), (last, f"other-{tag}")):
        sns.publish(TopicArn=topic, Message=body, MessageGroupId="g1",
                    MessageDeduplicationId=dedup)

    _, fifo_bodies = _collect_until(sqs, fifo_url, {first, last})
    assert fifo_bodies == [first, last], (
        f"the FIFO twin received {fifo_bodies!r}, expected [{first!r}, {last!r}] in order"
    )

    latency, std_bodies = _collect_until(sqs, std_url, {first, last})
    # Hold the duplicate's absence over a window sized from the delivery just measured.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        std_bodies.extend(_drain(sqs, std_url))
    assert duplicate not in std_bodies, (
        f"the standard queue received the deduplicated publish: {std_bodies!r}"
    )
    assert set(std_bodies) == {first, last}, (
        f"the standard queue received {sorted(set(std_bodies))!r}, expected {sorted({first, last})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
