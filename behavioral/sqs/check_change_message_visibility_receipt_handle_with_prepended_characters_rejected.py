"""change-message-visibility-receipt-handle-with-prepended-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-message-visibility-receipt-handle-with-prepended-characters-rejected"
GROUP = "receipt-handles"
SERVICES = ["sqs"]

_HIDE_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _bodies(sqs, url: str) -> list:
    """Bodies of whatever one long poll returns, each hidden again for ``_HIDE_S``."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                               VisibilityTimeout=_HIDE_S).get("Messages", [])
    return [m["Body"] for m in msgs]


def _receive_handles(sqs, url: str, want: int, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    got: dict = {}
    while len(got) < want:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                     VisibilityTimeout=_HIDE_S).get("Messages", []):
            got[m["Body"]] = m["ReceiptHandle"]
        if len(got) < want and time.monotonic() > deadline:
            raise AssertionError(f"received {sorted(got)!r} after {budget_s}s, wanted {want}")
    return got


def _latency(observe, budget_s: float = 60.0):
    """(seconds, result) until ``observe()`` first returns something non-empty."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control message did not reappear within {budget_s}s")


def _absent_for(observe, latency_s: float, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Characters placed before a real receipt handle make ChangeMessageVisibility refuse it as
    ReceiptHandleIsInvalid and leave the message hidden, while the same characters placed after
    the handle are accepted and the unaltered handle then releases the held message.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-rhpre-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    control, held = "released-through-suffixed-handle", "held-behind-prefixed-handle"
    for body in (control, held):
        sqs.send_message(QueueUrl=url, MessageBody=body)
    handles = _receive_handles(sqs, url, 2)

    # The legal neighbour: the same padding after the handle clears visibility.
    suffixed = handles[control] + "x" * (1025 - len(handles[control]))
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=suffixed, VisibilityTimeout=0)
    latency, first = _latency(lambda: _bodies(sqs, url))
    assert first == [control], f"after the suffixed change the queue returned {first!r}"

    prefixed = "x" * (1025 - len(handles[held])) + handles[held]
    got = _refusal(lambda: sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=prefixed, VisibilityTimeout=0))
    want = ("ReceiptHandleIsInvalid",
            f'The input receipt handle "{prefixed}" is not a valid receipt handle.')
    assert got == want, f"the prefixed handle answered {got!r}"

    seen = _absent_for(lambda: _bodies(sqs, url), latency)
    assert seen == [], f"{len(seen)} message(s) surfaced after the refused change: {seen!r}"

    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handles[held], VisibilityTimeout=0)
    _, released = _latency(lambda: _bodies(sqs, url))
    assert released == [held], f"the unaltered handle released {released!r}, expected [{held!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
