"""fifo-retry-sent-while-the-original-is-delayed-adds-no-copy."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-retry-sent-while-the-original-is-delayed-adds-no-copy"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]

_QUEUE_DELAY_S = 10
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _drop_queue(sqs, url):
    """Delete the queue; an already-missing queue counts as deleted."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_QUEUE:
            raise


def _consume(sqs, url, wait_s):
    """One receive; every message it returns is deleted so the group lock releases."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s,
        MessageSystemAttributeNames=["MessageDeduplicationId"],
    ).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


# timing:real-time — visibility: 10 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-delay-queues.html
@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """On a FIFO delay queue, a retry under the original's deduplication id while the original is
    still delayed adds no copy; a fresh id sent at the same moment is delivered behind the original.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifo-delay-dedup-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "DelaySeconds": str(_QUEUE_DELAY_S),
                    "VisibilityTimeout": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    group = "orders"
    held_id = "held-order-1"
    original = sqs.send_message(QueueUrl=url, MessageBody="original-body", MessageGroupId=group,
                                MessageDeduplicationId=held_id)
    retry = sqs.send_message(QueueUrl=url, MessageBody="retry-body", MessageGroupId=group,
                             MessageDeduplicationId=held_id)
    control = sqs.send_message(QueueUrl=url, MessageBody="control-body", MessageGroupId=group,
                               MessageDeduplicationId=f"{held_id}-fresh")
    assert retry["MessageId"] == original["MessageId"], (
        "the retry under a live deduplication id was answered with a new MessageId, not the original's"
    )
    assert control["MessageId"] != original["MessageId"], (
        "a send under a fresh deduplication id was answered with the original's MessageId"
    )

    start = time.monotonic()
    delivered = []
    while len(delivered) < 2:
        assert time.monotonic() - start < 120, (
            f"only {[m['Body'] for m in delivered]!r} arrived within 120s; expected the original "
            "and the fresh-id control"
        )
        delivered.extend(_consume(sqs, url, wait_s=20))
    latency = time.monotonic() - start

    bodies = [m["Body"] for m in delivered]
    assert bodies == ["original-body", "control-body"], (
        f"after the delay the group delivered {bodies!r}; expected the original then the control"
    )
    assert delivered[0]["MessageId"] == original["MessageId"], (
        "the first delivered message is not the one the original send created"
    )
    assert delivered[0]["Attributes"]["MessageDeduplicationId"] == held_id, (
        f"the original carries deduplication id {delivered[0]['Attributes']['MessageDeduplicationId']!r}"
    )

    # Hold for three times the control's own delivery latency: a copy of the retry, had one been
    # queued at the same moment, would be visible by then.
    late = []
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        late.extend(_consume(sqs, url, wait_s=2))
    assert late == [], f"{len(late)} more message(s) arrived: {[m['Body'] for m in late]!r}"

    # The queue counters are approximate and settle shortly after the deletes.
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
             "ApproximateNumberOfMessagesDelayed"]
    settle = time.monotonic() + 90
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        if set(counts.values()) == {"0"}:
            break
        assert time.monotonic() < settle, f"the drained queue still reports {counts!r} after 90s"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
