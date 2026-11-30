"""fifo-topic-republish-with-reused-dedup-id-never-reaches-the-fifo-queue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-republish-with-reused-dedup-id-never-reaches-the-fifo-queue"
GROUP = "sns-fifo-dedup"
SERVICES = ["sns", "sqs"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
SEQUENCE = re.compile(r"\d{20,}")


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _drain_until(sqs, url: str, last_body: str, budget_s: float) -> list[dict]:
    """Receive and delete every message until one with ``last_body`` arrives, in arrival order."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        for m in got:
            seen.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if any(m["Body"] == last_body for m in seen):
            return seen
    raise AssertionError(
        f"{last_body!r} never reached the queue in {budget_s:.0f}s; bodies seen: "
        f"{[m['Body'] for m in seen]!r}"
    )


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic accepts a republish carrying an already-used MessageDeduplicationId but never
    delivers it to its FIFO queue subscriber, while the next message in the group arrives after it.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    base = ctx.unique_name("sim2real-xsvc-dedup-")
    topic_arn = sns.create_topic(
        Name=base + ".fifo", Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": "sns-fifo-dedup"}],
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
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    reused = ctx.unique_name("dedup-")
    first = sns.publish(TopicArn=topic_arn, Message="first", MessageGroupId="ledger",
                        MessageDeduplicationId=reused)
    repeat = sns.publish(TopicArn=topic_arn, Message="repeat", MessageGroupId="ledger",
                         MessageDeduplicationId=reused)
    fresh = ctx.unique_name("dedup-")
    after = sns.publish(TopicArn=topic_arn, Message="after", MessageGroupId="ledger",
                        MessageDeduplicationId=fresh)
    for label, resp in (("first", first), ("repeat", repeat), ("after", after)):
        assert UUID.fullmatch(resp.get("MessageId", "")), (
            f"the {label} publish MessageId {resp.get('MessageId')!r} is not a lowercase UUID"
        )
        assert SEQUENCE.fullmatch(resp.get("SequenceNumber", "")), (
            f"the {label} publish SequenceNumber {resp.get('SequenceNumber')!r} is not 20+ digits"
        )
    assert repeat["MessageId"] == first["MessageId"], (
        "the republish with a reused deduplication id returned a MessageId other than the first's"
    )
    assert after["MessageId"] != first["MessageId"], "a fresh deduplication id reused a MessageId"

    # One group is delivered in order, so a delivered repeat would precede "after".
    seen = _drain_until(sqs, queue_url, "after", 120.0)
    bodies = [m["Body"] for m in seen]
    assert bodies == ["first", "after"], (
        f"queue received {bodies!r}; the reused deduplication id should be delivered once"
    )
    groups = {m["Attributes"].get("MessageGroupId") for m in seen}
    assert groups == {"ledger"}, f"delivered under message groups {sorted(map(str, groups))!r}"
    dedups = [m["Attributes"].get("MessageDeduplicationId") for m in seen]
    assert dedups == [reused, fresh], (
        f"deliveries carry MessageDeduplicationIds {dedups!r}, not the ids each was published with"
    )

    # Both counters settle to zero once the two deliveries are deleted; a held copy keeps one up.
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=names)["Attributes"]
        if all(counts[n] == "0" for n in names) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert all(counts[n] == "0" for n in names), f"queue still counts {counts!r} after 'after'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
