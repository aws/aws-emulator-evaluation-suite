"""dedup-id-reused-across-groups-survives-only-when-topic-and-queue-scope-it-per-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedup-id-reused-across-groups-survives-only-when-topic-and-queue-scope-it-per-group"
GROUP = "sns-fifo-dedup-scope"
SERVICES = ["sns", "sqs"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and tolerates only the resource's own not-found codes."""
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _wire(ctx, sns, sqs, scope: str, queue_scope: str) -> tuple[str, str]:
    """A FIFO topic of ``scope`` raw-delivering to a FIFO queue of ``queue_scope``: (ARN, URL)."""
    base = ctx.unique_name("sim2real-xsvc-scope-")
    topic_arn = sns.create_topic(
        Name=base + ".fifo",
        Attributes={"FifoTopic": "true", "FifoThroughputScope": scope},
        Tags=[{"Key": "sim2real", "Value": "sns-fifo-dedup-scope"}],
    )["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url = sqs.create_queue(
        QueueName=base + "-q.fifo",
        Attributes={"FifoQueue": "true", "DeduplicationScope": queue_scope},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return topic_arn, url


def _by_group(sqs, url: str, closing: set[str], budget_s: float) -> dict[str, list[str]]:
    """Bodies per message group, received and deleted until every ``closing`` body has arrived."""
    groups: dict[str, list[str]] = {}
    arrived: set[str] = set()
    deadline = time.monotonic() + budget_s
    while not closing <= arrived:
        if time.monotonic() > deadline:
            raise AssertionError(f"closing messages {sorted(closing - arrived)!r} missing; got {groups!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", []):
            groups.setdefault(m["Attributes"]["MessageGroupId"], []).append(m["Body"])
            arrived.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return groups


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A MessageDeduplicationId reused in a second message group is dropped by a Topic-scoped FIFO
    topic, and by a queue-scoped FIFO queue the id is forwarded to; it survives only when both the
    topic and the queue scope deduplication to the message group.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_wide, wide_queue = _wire(ctx, sns, sqs, "Topic", "messageGroup")
    per_group, group_queue = _wire(ctx, sns, sqs, "MessageGroup", "messageGroup")
    per_group_q, queue_wide = _wire(ctx, sns, sqs, "MessageGroup", "queue")

    for arn, label in ((topic_wide, "Topic"), (per_group, "MessageGroup"), (per_group_q, "MessageGroup")):
        scope = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("FifoThroughputScope")
        assert scope == label, f"topic created with scope {label!r} reports {scope!r}"

    shared = ctx.unique_name("dedup-")
    for arn in (topic_wide, per_group, per_group_q):
        sent = [
            sns.publish(TopicArn=arn, Message="east-1", MessageGroupId="east",
                        MessageDeduplicationId=shared),
            sns.publish(TopicArn=arn, Message="west-1", MessageGroupId="west",
                        MessageDeduplicationId=shared),
            # The group's next message is the barrier: a delivered west-1 would arrive before it.
            sns.publish(TopicArn=arn, Message="west-2", MessageGroupId="west",
                        MessageDeduplicationId=ctx.unique_name("dedup-")),
        ]
        for resp in sent:
            assert UUID.fullmatch(resp.get("MessageId", "")), (
                f"Publish MessageId {resp.get('MessageId')!r} is not a lowercase UUID"
            )

    wide = _by_group(sqs, wide_queue, {"east-1", "west-2"}, 120.0)
    assert wide == {"east": ["east-1"], "west": ["west-2"]}, (
        f"a Topic-scoped topic delivered {wide!r}; the id reused in group 'west' should be dropped"
    )
    queue_scoped = _by_group(sqs, queue_wide, {"east-1", "west-2"}, 120.0)
    assert queue_scoped == {"east": ["east-1"], "west": ["west-2"]}, (
        f"a queue-scoped queue kept {queue_scoped!r}; the forwarded reused id should be dropped"
    )
    scoped = _by_group(sqs, group_queue, {"east-1", "west-2"}, 120.0)
    assert scoped == {"east": ["east-1"], "west": ["west-1", "west-2"]}, (
        f"group scope at both ends delivered {scoped!r}; each group should keep its own copy"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
