"""receive-wait-time-below-zero-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-wait-time-below-zero-rejected"
GROUP = "long-polling"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_PER_CALL_REFUSAL = (
    "InvalidParameterValue",
    "Value -1 for parameter WaitTimeSeconds is invalid. Reason: Must be >= 0 and <= 20, if provided.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the queue's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _wait_attr(sqs, url: str) -> str:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ReceiveMessageWaitTimeSeconds"])
    return attrs["Attributes"]["ReceiveMessageWaitTimeSeconds"]


def _receive_body(sqs, url: str, wait_s: int, budget_s: float = 30.0) -> list[str]:
    """Bodies from long polls of ``wait_s`` seconds, until one arrives or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=wait_s, MaxNumberOfMessages=1)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if bodies or time.monotonic() > deadline:
            return bodies


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A wait time below zero is refused per call and as a queue attribute, leaving the queue as it
    was, while the legal neighbour 1 second, the shortest long poll, is accepted and delivers.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/best-practices-setting-up-long-polling.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-waitneg-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    before = _wait_attr(sqs, url)
    assert before == "0", f"a new queue's ReceiveMessageWaitTimeSeconds was {before!r}, expected '0'"

    # Per call: -1 is refused with the documented range in its message.
    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, WaitTimeSeconds=-1))
    assert got == _PER_CALL_REFUSAL, f"ReceiveMessage(WaitTimeSeconds=-1) answered {got!r}"

    # Legal neighbour: a 1-second long poll on the same queue returns a message sent to it.
    sqs.send_message(QueueUrl=url, MessageBody="one-second-long-poll")
    bodies = _receive_body(sqs, url, 1)
    assert bodies == ["one-second-long-poll"], (
        f"a WaitTimeSeconds=1 long poll returned {bodies!r}, expected the one message sent"
    )

    # Queue attribute: -1 is refused and the attribute keeps its value.
    got = _refusal(
        lambda: sqs.set_queue_attributes(
            QueueUrl=url, Attributes={"ReceiveMessageWaitTimeSeconds": "-1"}
        )
    )
    expected = ("InvalidAttributeValue", "Invalid value for the parameter ReceiveMessageWaitTimeSeconds.")
    assert got == expected, f"SetQueueAttributes(ReceiveMessageWaitTimeSeconds=-1) answered {got!r}"
    after_refusal = _wait_attr(sqs, url)
    assert after_refusal == "0", (
        f"the refused -1 left ReceiveMessageWaitTimeSeconds at {after_refusal!r}, expected '0'"
    )

    # Legal neighbour: the same attribute set to 1 is accepted and read back.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"ReceiveMessageWaitTimeSeconds": "1"})
    # Attribute changes may take a while to show, so the read polls until it converges.
    deadline = time.monotonic() + 60.0
    after_set = _wait_attr(sqs, url)
    while after_set != "1" and time.monotonic() < deadline:
        time.sleep(2)
        after_set = _wait_attr(sqs, url)
    assert after_set == "1", f"ReceiveMessageWaitTimeSeconds read back {after_set!r} after setting '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
