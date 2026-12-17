"""chained-dead-letter-queues-carry-a-message-through-both-hops."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-dead-letter-queues-carry-a-message-through-both-hops"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_BODY = "parcel scan failed twice"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, prefix: str, dlq_arn: str | None = None) -> tuple[str, str]:
    attrs = {}
    if dlq_arn:
        attrs["RedrivePolicy"] = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), Attributes=attrs,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def _counts(sqs, url: str) -> tuple[str, str]:
    a = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return a["ApproximateNumberOfMessages"], a["ApproximateNumberOfMessagesNotVisible"]


def _poll(ctx, read, want, what: str, budget_s: float = 120.0):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(budget_s, max(left - 30, 5))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dead-letter queue that has its own redrive policy passes an exhausted message on to the
    next queue, which receives the same message naming the middle queue as its source.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    last_url, last_arn = _queue(ctx, sqs, "sim2real-dlqch-last-")
    mid_url, mid_arn = _queue(ctx, sqs, "sim2real-dlqch-mid-", last_arn)
    head_url, _ = _queue(ctx, sqs, "sim2real-dlqch-head-", mid_arn)

    sent = sqs.send_message(QueueUrl=head_url, MessageBody=_BODY)
    assert isinstance(sent.get("MessageId"), str) and _UUID.match(sent["MessageId"]), (
        f"SendMessage returned MessageId {sent.get('MessageId')!r}, not a UUID"
    )
    got = sqs.receive_message(QueueUrl=head_url, WaitTimeSeconds=5, VisibilityTimeout=0).get(
        "Messages", [])
    assert [m["MessageId"] for m in got] == [sent["MessageId"]], (
        f"first receive on the head queue returned {len(got)} message(s), expected the one sent"
    )

    def _hop(src_url: str, dst_url: str):
        sqs.receive_message(QueueUrl=src_url, WaitTimeSeconds=2, VisibilityTimeout=0)
        return _counts(sqs, dst_url)

    _poll(ctx, lambda: _hop(head_url, mid_url) != ("0", "0"), True, "message reaching the middle")
    _poll(ctx, lambda: _hop(mid_url, last_url), ("1", "0"), "last queue (visible, in flight)")
    _poll(ctx, lambda: _counts(sqs, head_url), ("0", "0"), "head queue after both hops")
    _poll(ctx, lambda: _counts(sqs, mid_url), ("0", "0"), "middle queue after both hops")

    out = sqs.receive_message(QueueUrl=last_url, WaitTimeSeconds=5,
                              MessageSystemAttributeNames=["All"]).get("Messages", [])
    assert len(out) == 1, f"last queue returned {len(out)} message(s), expected 1"
    msg = out[0]
    assert msg["Body"] == _BODY, f"last queue body {msg['Body']!r}, sent {_BODY!r}"
    assert msg["MessageId"] == sent["MessageId"], (
        f"last queue MessageId differs from the one SendMessage returned ({msg['MessageId']!r})"
    )
    source = msg["Attributes"].get("DeadLetterQueueSourceArn")
    assert source == mid_arn, (
        f"DeadLetterQueueSourceArn is {source!r}, expected the middle queue {mid_arn!r}"
    )

    listed = []
    for page in sqs.get_paginator("list_dead_letter_source_queues").paginate(QueueUrl=last_url):
        listed.extend(page.get("queueUrls", []))
    assert listed == [mid_url], f"last queue lists {len(listed)} source queue(s), expected the middle"

    sqs.delete_message(QueueUrl=last_url, ReceiptHandle=msg["ReceiptHandle"])
    _poll(ctx, lambda: _counts(sqs, last_url), ("0", "0"), "last queue after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
