"""fifo-topic-republish-with-a-used-dedup-id-is-accepted-but-never-delivered."""

from __future__ import annotations

import json
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-republish-with-a-used-dedup-id-is-accepted-but-never-delivered"
GROUP = "fifo-deduplication"
SERVICES = ["sns", "sqs"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _collect_through(sqs, url: str, last_bodies: set[str], budget_s: float) -> list[dict]:
    """Receive and delete in arrival order until every body in ``last_bodies`` is seen."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageDeduplicationId", "MessageGroupId"],
        ).get("Messages", [])
        for m in batch:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        got.extend(batch)
        if last_bodies <= {m["Body"] for m in got}:
            return got
    raise AssertionError(f"{sorted(last_bodies)!r} did not all reach the FIFO queue in {budget_s}s")


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A FIFO topic with topic-wide deduplication accepts republishes that reuse a delivered
    deduplication ID, in its group or another, yet the subscribed FIFO queue receives none of them.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/fifo-message-dedup.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-dedup-") + ".fifo",
        Attributes={"FifoTopic": "true", "FifoThroughputScope": "Topic"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-dedup-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
                        }
                    ],
                }
            )
        },
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn,
        Protocol="sqs",
        Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"},
        ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    n = os.urandom(4).hex()
    used, fresh, other = f"used-{n}", f"fresh-{n}", f"other-{n}"
    first, again, elsewhere = f"first-{n}", f"again-{n}", f"elsewhere-{n}"
    last, refund = f"last-{n}", f"refund-{n}"

    def publish(body: str, group: str, dedup: str) -> dict:
        return sns.publish(
            TopicArn=topic_arn, Message=body, MessageGroupId=group, MessageDeduplicationId=dedup
        )

    published = publish(first, "orders", used)
    repeat_same_group = publish(again, "orders", used)
    repeat_other_group = publish(elsewhere, "refunds", used)
    later = publish(last, "orders", fresh)
    publish(refund, "refunds", other)
    for name, resp in (
        ("first publish", published),
        ("same group republish", repeat_same_group),
        ("other group republish", repeat_other_group),
    ):
        assert UUID.fullmatch(resp.get("MessageId", "")), (
            f"the {name} returned a MessageId that is not a UUID: {resp.get('MessageId')!r}"
        )
    seqs = [r.get("SequenceNumber", "") for r in (published, later)]
    assert all(s.isdigit() for s in seqs) and int(seqs[0]) < int(seqs[1]), (
        f"the orders group's SequenceNumbers are not increasing digit strings: {seqs!r}"
    )

    # Each group is delivered in publish order, so a duplicate that got through would arrive
    # before the fresh message published after it in the same group.
    got = _collect_through(sqs, url, {last, refund}, 120)
    by_group: dict[str, list[tuple[str, str]]] = {}
    for m in got:
        a = m["Attributes"]
        entry = (m["Body"], a["MessageDeduplicationId"])
        by_group.setdefault(a["MessageGroupId"], []).append(entry)
    assert by_group == {
        "orders": [(first, used), (last, fresh)],
        "refunds": [(refund, other)],
    }, f"the FIFO queue received {by_group!r}; neither republish of {used!r} may appear"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
