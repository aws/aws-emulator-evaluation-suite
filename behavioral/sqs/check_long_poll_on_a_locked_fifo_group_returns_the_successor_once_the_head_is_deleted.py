"""long-poll-on-a-locked-fifo-group-returns-the-successor-once-the-head-is-deleted."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-on-a-locked-fifo-group-returns-the-successor-once-the-head-is-deleted"
GROUP = "long-polling"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A long poll treats a FIFO message behind an in-flight group head as unavailable: it ends
    empty while the head is held, and a poll open when the head is deleted returns the successor.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-lp-lock-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "300"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    for i, body in enumerate(["step one", "step two"]):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="pipeline",
                         MessageDeduplicationId=f"step-{i}")

    head = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
    heads = head.get("Messages", [])
    assert [m["Body"] for m in heads] == ["step one"], (
        f"first receive returned {[m['Body'] for m in heads]!r}, expected the group head only"
    )

    held = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert held.get("Messages", []) == [], (
        f"a long poll while the head is in flight returned "
        f"{[m['Body'] for m in held.get('Messages', [])]!r}; the group must stay locked"
    )

    poll_sent = threading.Event()

    def mark_sent(**_kwargs) -> None:
        poll_sent.set()

    sqs.meta.events.register("before-send.sqs.ReceiveMessage", mark_sent)
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(
            sqs.receive_message, QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=20
        )
        assert poll_sent.wait(timeout=15), "the 20 s long poll was never sent"
        # fixed-wait: holds the delete until the poll has reached the queue and is waiting there
        time.sleep(5)
        assert not waiting.done(), (
            f"a 20 s long poll on a locked group returned after about 5 s with "
            f"{[m['Body'] for m in waiting.result().get('Messages', [])]!r}; it must stay open"
        )
        sqs.delete_message(QueueUrl=url, ReceiptHandle=heads[0]["ReceiptHandle"])
        woken = waiting.result(timeout=60)
    sqs.meta.events.unregister("before-send.sqs.ReceiveMessage", mark_sent)

    bodies = [m["Body"] for m in woken.get("Messages", [])]
    assert bodies == ["step two"], (
        f"the poll open across the head's delete returned {bodies!r}, expected ['step two']"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=woken["Messages"][0]["ReceiptHandle"])

    after = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert after.get("Messages", []) == [], (
        f"the deleted head came back: {[m['Body'] for m in after.get('Messages', [])]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
