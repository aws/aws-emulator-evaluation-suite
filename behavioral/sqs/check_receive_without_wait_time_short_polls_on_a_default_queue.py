"""receive-without-wait-time-short-polls-on-a-default-queue."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-without-wait-time-short-polls-on-a-default-queue"
GROUP = "polling"
SERVICES = ["sqs"]


def _drop_queue(sqs, url: str):
    def run_undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A default queue reports ReceiveMessageWaitTimeSeconds 0, so a ReceiveMessage omitting
    WaitTimeSeconds short-polls: it answers an empty queue while a 20 s long poll opened before
    it still waits, and the same omitted form still receives a sent message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortpoll-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    poller = ctx.client("sqs")
    dispatched = threading.Event()
    poller.meta.events.register("before-send.sqs.ReceiveMessage", lambda **_: dispatched.set())

    # The explicit 20 s long poll is on the wire before the attribute read starts, and the
    # omitted-WaitTimeSeconds call follows that read's answer; nothing is sent until it has
    # answered. Had that call long-polled, the earlier long poll would have ended before it.
    with ThreadPoolExecutor(max_workers=1) as pool:
        held = pool.submit(
            poller.receive_message, QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20
        )
        left = ctx.time_left()
        send_cap = 15.0 if left is None else max(1.0, min(15.0, left - 15.0))
        assert dispatched.wait(timeout=send_cap), "the WaitTimeSeconds=20 long poll was never sent"
        wait_attr = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["ReceiveMessageWaitTimeSeconds"]
        )["Attributes"].get("ReceiveMessageWaitTimeSeconds")
        first = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1)
        still_open = not held.done()
        sqs.send_message(QueueUrl=url, MessageBody="long-poll-wake")
        woken = held.result(timeout=40).get("Messages", [])
    assert wait_attr == "0", f"a default queue's ReceiveMessageWaitTimeSeconds was {wait_attr!r}"
    assert not first.get("Messages"), (
        f"an empty queue returned messages to a short poll: {first.get('Messages')!r}"
    )
    assert still_open, (
        "ReceiveMessage without WaitTimeSeconds answered only after a WaitTimeSeconds=20 long poll "
        "opened before it on the same empty queue had ended"
    )
    assert [m["Body"] for m in woken] == ["long-poll-wake"], (
        f"the open long poll returned bodies {[m['Body'] for m in woken]!r} after the send"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=woken[0]["ReceiptHandle"])

    sqs.send_message(QueueUrl=url, MessageBody="short-poll-control")
    # A short poll samples a subset of servers, so a lone message can take several polls to surface.
    left = ctx.time_left()
    deadline = time.monotonic() + (120 if left is None else max(5.0, min(120.0, left - 15.0)))
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1).get("Messages", [])
        if got:
            break
        if time.monotonic() > deadline:
            raise AssertionError("repeated short polls never returned the sent message")
        time.sleep(1)
    assert [m["Body"] for m in got] == ["short-poll-control"], (
        f"short poll returned bodies {[m['Body'] for m in got]!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=got[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
