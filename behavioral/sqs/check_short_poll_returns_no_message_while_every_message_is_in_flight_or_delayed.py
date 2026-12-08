"""short-poll-returns-no-message-while-every-message-is-in-flight-or-delayed."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-poll-returns-no-message-while-every-message-is-in-flight-or-delayed"
GROUP = "polling"
SERVICES = ["sqs"]

_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _short_poll(sqs, url: str) -> list[dict]:
    """One receive that waits for nothing: WaitTimeSeconds 0 on a queue with no receive wait."""
    return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=0).get(
        "Messages", []
    )


def _counts(sqs, url: str) -> tuple[int, int, int]:
    """(visible, in flight, delayed) as GetQueueAttributes reports them."""
    a = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
                        "ApproximateNumberOfMessagesDelayed"],
    )["Attributes"]
    return (int(a["ApproximateNumberOfMessages"]), int(a["ApproximateNumberOfMessagesNotVisible"]),
            int(a["ApproximateNumberOfMessagesDelayed"]))


def _settle_counts(sqs, url: str, want: tuple[int, int, int]) -> None:
    """Poll the approximate counts, which lag the sends, until they read ``want``."""
    deadline = time.monotonic() + 90
    while True:
        counts = _counts(sqs, url)
        if counts == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert counts == want, f"(visible, in flight, delayed) settled at {counts!r}, expected {want!r}"


def _drain_short(sqs, url: str) -> list[str]:
    """Short-poll until a receive returns messages, delete them and return their bodies.

    A short poll samples a subset of servers, so one empty answer does not prove the queue empty.
    """
    deadline = time.monotonic() + 30
    while True:
        msgs = _short_poll(sqs, url)
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if msgs or time.monotonic() > deadline:
            return [m["Body"] for m in msgs]
        time.sleep(1)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A short poll returns no message while the queue's only messages are in flight or delayed;
    a visible message is returned alone, and an in-flight one made visible again is returned
    while the delayed one stays held.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-hiddenpoll-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_FOUND))

    run_id = uuid.uuid4().hex[:8]
    inflight, delayed, visible = f"inflight-{run_id}", f"delayed-{run_id}", f"visible-{run_id}"
    sqs.send_message(QueueUrl=url, MessageBody=inflight)
    got: list[dict] = []
    deadline = time.monotonic() + 60
    while not got and time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5, VisibilityTimeout=600
        ).get("Messages", [])
    assert [m["Body"] for m in got] == [inflight], f"taking the first message in flight gave {got!r}"
    receipt = got[0]["ReceiptHandle"]
    sqs.send_message(QueueUrl=url, MessageBody=delayed, DelaySeconds=600)
    _settle_counts(sqs, url, (0, 1, 1))

    hidden = _short_poll(sqs, url)
    assert hidden == [], (
        f"a short poll returned hidden messages: {[m['Body'] for m in hidden]!r}"
    )

    sqs.send_message(QueueUrl=url, MessageBody=visible)
    bodies = _drain_short(sqs, url)
    assert bodies == [visible], (
        f"short polls after the visible send returned {bodies!r}, expected only {visible!r}"
    )

    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=receipt, VisibilityTimeout=0)
    bodies = _drain_short(sqs, url)
    assert bodies == [inflight], (
        f"short polls after the in-flight message was made visible returned {bodies!r}, "
        f"expected only {inflight!r}"
    )
    _settle_counts(sqs, url, (0, 0, 1))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
