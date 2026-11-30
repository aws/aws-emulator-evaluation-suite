"""send-message-batch-total-at-one-mebibyte-accepted-one-byte-over-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-total-at-one-mebibyte-accepted-one-byte-over-rejected"
GROUP = "batch-limits"
SERVICES = ["sqs"]

_MIB = 1_048_576
_HALF = _MIB // 2
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the over-limit batch was accepted: {answer!r}")


def _collect(sqs, url, want: int, budget_s: float = 90.0) -> dict:
    """Body length per first character for ``want`` distinct messages, deleting each as read."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while len(seen) < want and time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            seen[msg["Body"][0]] = len(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    assert len(seen) == want, f"read {len(seen)} of {want} messages within {budget_s}s: {seen!r}"
    return seen


def _drop_queue(sqs, url):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SendMessageBatch whose bodies total exactly 1,048,576 bytes is accepted whole, and one
    whose bodies total 1,048,577 bytes is refused whole, enqueueing none of its entries.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-batch-mib-"),
        Attributes={"MaximumMessageSize": str(_MIB)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    over = [
        {"Id": "o1", "MessageBody": "p" * _HALF},
        {"Id": "o2", "MessageBody": "q" * (_HALF + 1)},
    ]
    got = _refusal(lambda: sqs.send_message_batch(QueueUrl=url, Entries=over))
    expected = (
        "AWS.SimpleQueueService.BatchRequestTooLong",
        f"Batch requests cannot be longer than {_MIB} bytes. You have sent {_MIB + 1} bytes.",
    )
    assert got == expected, f"a {_MIB + 1}-byte batch answered {got!r}"

    at_limit = [
        {"Id": "a1", "MessageBody": "x" * _HALF},
        {"Id": "a2", "MessageBody": "y" * _HALF},
    ]
    sent = sqs.send_message_batch(QueueUrl=url, Entries=at_limit)
    assert not sent.get("Failed"), f"the {_MIB}-byte batch had failed entries: {sent['Failed']!r}"
    assert {e["Id"] for e in sent["Successful"]} == {"a1", "a2"}, (
        f"the {_MIB}-byte batch reported ids {sorted(e['Id'] for e in sent['Successful'])!r}"
    )

    # Only the accepted batch's two messages exist: the refused one left nothing behind.
    lengths = _collect(sqs, url, 2)
    assert lengths == {"x": _HALF, "y": _HALF}, (
        f"queue held bodies (first char -> length) {lengths!r}, expected x and y of {_HALF} bytes"
    )
    stray = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3)
    assert stray.get("Messages", []) == [], (
        f"{len(stray.get('Messages', []))} further message(s) followed the accepted batch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
