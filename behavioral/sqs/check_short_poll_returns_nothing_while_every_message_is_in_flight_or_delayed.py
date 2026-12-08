"""short-poll-returns-nothing-while-every-message-is-in-flight-or-delayed."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-poll-returns-nothing-while-every-message-is-in-flight-or-delayed"
GROUP = "data-plane"
SERVICES = ["sqs"]

_DELAY_S = 15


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


def _until(read, want, *, budget_s: float, what: str):
    """Poll ``read()`` until it equals ``want``; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r} within {budget_s}s, last read {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A short-poll receive on a queue whose only messages are one in flight and one delayed
    returns no message, and both are returned once the in-flight one is released and the delay
    elapses.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortheld-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0", "VisibilityTimeout": "120"},
        tags={"sim2real": "short-poll-held"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    token = uuid.uuid4().hex[:10]
    sqs.send_message(QueueUrl=url, MessageBody=f"held-{token}")
    held = []
    deadline = time.monotonic() + 30
    while not held:
        held = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                   WaitTimeSeconds=1).get("Messages", [])
        if not held and time.monotonic() > deadline:
            raise AssertionError("the first message was not received within 30s")
    assert held[0]["Body"] == f"held-{token}", f"received {held[0]['Body']!r}, sent held-{token}"
    sqs.send_message(QueueUrl=url, MessageBody=f"late-{token}", DelaySeconds=_DELAY_S)

    def counts():
        a = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
            "ApproximateNumberOfMessagesDelayed"])["Attributes"]
        return (a["ApproximateNumberOfMessages"], a["ApproximateNumberOfMessagesNotVisible"],
                a["ApproximateNumberOfMessagesDelayed"])

    _until(counts, ("0", "1", "1"), budget_s=45,
           what="visible, in-flight and delayed counts")

    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10)
    assert resp.get("Messages", []) == [], (
        f"no message is visible, yet the short poll returned "
        f"{[m['Body'] for m in resp.get('Messages', [])]!r}")

    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=held[0]["ReceiptHandle"],
                                  VisibilityTimeout=0)
    bodies: set = set()
    deadline = time.monotonic() + _DELAY_S + 30
    # Long polls here: the collection must reach every server, unlike the short poll under test.
    while bodies != {f"held-{token}", f"late-{token}"}:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(bodies)!r} became receivable after release and delay")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=5).get("Messages", []):
            bodies.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
