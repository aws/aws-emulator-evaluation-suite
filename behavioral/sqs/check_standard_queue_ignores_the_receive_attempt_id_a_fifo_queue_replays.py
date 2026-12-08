"""standard-queue-ignores-the-receive-attempt-id-a-fifo-queue-replays."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-ignores-the-receive-attempt-id-a-fifo-queue-replays"
GROUP = "receive-attempt"
SERVICES = ["sqs"]

_TOKEN = "attempt-1"
_LONG_TOKEN = "t" * 129


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected ReceiveMessage to be refused, but it answered {result!r}")


def _bodies(resp: dict) -> list:
    return [m["Body"] for m in resp.get("Messages", [])]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ReceiveRequestAttemptId applies only to FIFO queues: a standard queue neither replays a batch
    for a repeated token nor validates it, while a FIFO twin replays the batch and refuses a
    129-character token.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    missing = "AWS.SimpleQueueService.NonExistentQueue"
    std_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-attstd-"),
                               tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=std_url), missing))
    fifo_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-attfifo-") + ".fifo",
                                Attributes={"FifoQueue": "true"},
                                tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=fifo_url), missing))

    def receive(url: str, token: str) -> dict:
        return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
                                   VisibilityTimeout=120, ReceiveRequestAttemptId=token)

    # Standard queue: the repeated token reads the next visible message, not the first batch.
    sqs.send_message(QueueUrl=std_url, MessageBody="std-first")
    first = receive(std_url, _TOKEN)
    assert _bodies(first) == ["std-first"], f"first standard receive got {_bodies(first)!r}"
    sqs.send_message(QueueUrl=std_url, MessageBody="std-second")
    again = receive(std_url, _TOKEN)
    assert _bodies(again) == ["std-second"], (
        f"a repeated token on a standard queue returned {_bodies(again)!r}; expected the newly "
        "sent message, since the in-flight one is hidden and no batch is replayed"
    )
    unchecked = sqs.receive_message(QueueUrl=std_url, WaitTimeSeconds=1,
                                    ReceiveRequestAttemptId=_LONG_TOKEN)
    assert _bodies(unchecked) == [], (
        f"with both messages in flight a standard receive returned {_bodies(unchecked)!r}"
    )

    # FIFO twin: the same sequence replays the first batch for the repeated token.
    sqs.send_message(QueueUrl=fifo_url, MessageBody="fifo-first", MessageGroupId="g1",
                     MessageDeduplicationId="d1")
    batch = receive(fifo_url, _TOKEN)
    assert _bodies(batch) == ["fifo-first"], f"first FIFO receive got {_bodies(batch)!r}"
    sqs.send_message(QueueUrl=fifo_url, MessageBody="fifo-second", MessageGroupId="g2",
                     MessageDeduplicationId="d2")
    replay = receive(fifo_url, _TOKEN)
    assert _bodies(replay) == ["fifo-first"], (
        f"a repeated token on a FIFO queue returned {_bodies(replay)!r}, not the replayed batch"
    )

    got = _refusal(lambda: sqs.receive_message(QueueUrl=fifo_url, WaitTimeSeconds=1,
                                               ReceiveRequestAttemptId=_LONG_TOKEN))
    want = ("InvalidParameterValue",
            f"Value {_LONG_TOKEN} for parameter ReceiveRequestAttemptId is invalid. Reason: "
            "ReceiveRequestAttemptId can only include alphanumeric and punctuation characters. "
            "1 to 128 in length.")
    assert got == want, f"129-character token on FIFO answered {got!r}, expected {want!r}"

    fresh = receive(fifo_url, "attempt-2")
    assert _bodies(fresh) == ["fifo-second"], (
        f"a fresh token on the FIFO queue returned {_bodies(fresh)!r}, expected the other group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
