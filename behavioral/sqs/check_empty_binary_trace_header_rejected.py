"""empty-binary-trace-header-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-binary-trace-header-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"
_REFUSAL = "Message system attribute 'AWSTraceHeader' must contain a non-empty value of type 'Binary'."


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SendMessage refuses an AWSTraceHeader typed Binary with an empty BinaryValue and enqueues
    nothing, while the same header with one byte of value is accepted and delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_MessageSystemAttributeValue.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-sqs-trbin-"),
                           tags={"sim2real": "trace-header-empty-binary"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_FOUND))

    def send(body: str, value: bytes):
        return sqs.send_message(
            QueueUrl=url, MessageBody=body,
            MessageSystemAttributes={"AWSTraceHeader": {"DataType": "Binary", "BinaryValue": value}})

    code, message = _refusal(lambda: send("empty binary header", b""))
    assert (code, message) == ("InvalidParameterValue", _REFUSAL), (
        f"empty Binary AWSTraceHeader answered {code!r} {message!r}")

    accepted = send("one byte binary header", b"\x01")
    assert accepted.get("MessageId"), f"the one-byte neighbour was not enqueued: {accepted!r}"

    latency, first = _latency(lambda: _receive(sqs, url))
    late = _absent_for(lambda: _receive(sqs, url), latency)
    bodies = sorted(first + late)
    assert bodies == ["one byte binary header"], (
        f"the queue delivered {bodies!r}; only the one-byte neighbour was accepted")


def _receive(sqs, url: str) -> list:
    """Bodies of one receive, each deleted once read."""
    got = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        got.append(msg["Body"])
    return got


def _refusal(call) -> tuple[str, str]:
    """(Code, Message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was accepted instead of refused: {result!r}")


def _latency(observe, *, budget_s: float = 60.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the accepted neighbour never arrived in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
