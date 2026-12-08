"""long-poll-on-held-fifo-group-returns-next-message-once-head-is-deleted."""
from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-on-held-fifo-group-returns-next-message-once-head-is-deleted"
GROUP = "fifo"
SERVICES = ["sqs"]

_WAIT_S = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and the runner's remaining time less a margin."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, (cap_s if left is None else left) - 5.0))


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A long poll on a FIFO queue whose only group is held by an in-flight head does not return
    the group's next message early; it waits and returns that message once the head is deleted.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-heldlp-") + ".fifo",
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "120"},
        tags={"sim2real": "held-group-long-poll"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    token = uuid.uuid4().hex[:10]
    for step in ("head", "next"):
        sqs.send_message(QueueUrl=url, MessageBody=f"{step}-{token}", MessageGroupId="ledger",
                         MessageDeduplicationId=f"{step}-{token}")

    head = None
    deadline = time.monotonic() + 30
    while head is None:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                  WaitTimeSeconds=1).get("Messages", [])
        if got:
            head = got[0]
        elif time.monotonic() > deadline:
            raise AssertionError("the head message was not received within 30s")
    assert head["Body"] == f"head-{token}", f"the group must yield its head first, got {head['Body']!r}"

    held = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=0).get("Messages", [])
    assert held == [], (
        f"while the head is in flight the group must yield nothing, got {[m['Body'] for m in held]!r}")

    poller = ctx.client("sqs")
    dispatched = threading.Event()
    poller.meta.events.register_first("before-send.sqs.ReceiveMessage",
                                      lambda **_: dispatched.set())

    def _long_poll():
        msgs = poller.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                      WaitTimeSeconds=_WAIT_S).get("Messages", [])
        return time.monotonic(), msgs

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_long_poll)
        assert dispatched.wait(timeout=_bounded(ctx, 10)), "the long poll was never dispatched"
        # fixed-wait: lets the long poll reach the queue while the group is still held.
        time.sleep(3)
        deleted_at = time.monotonic()
        sqs.delete_message(QueueUrl=url, ReceiptHandle=head["ReceiptHandle"])
        returned_at, msgs = future.result(timeout=_bounded(ctx, _WAIT_S + 30))

    bodies = [m["Body"] for m in msgs]
    assert bodies == [f"next-{token}"], (
        f"the long poll must return the group's next message once the head is deleted, "
        f"got {bodies!r}")
    assert returned_at >= deleted_at, (
        "the long poll returned the next message before the held head was deleted")
    sqs.delete_message(QueueUrl=url, ReceiptHandle=msgs[0]["ReceiptHandle"])

    drained = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=1).get("Messages", [])
    assert drained == [], f"both messages were deleted, yet the queue returned {len(drained)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
