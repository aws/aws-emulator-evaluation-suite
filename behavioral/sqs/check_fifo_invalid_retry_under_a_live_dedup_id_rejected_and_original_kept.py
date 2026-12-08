"""fifo-invalid-retry-under-a-live-dedup-id-rejected-and-original-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-invalid-retry-under-a-live-dedup-id-rejected-and-original-kept"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_XML_CHARS = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises with what it returned."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the retry was expected to be refused but was accepted: {resp!r}")


def _collect(sqs, url: str, *, budget_s: float = 60.0) -> list:
    """Receive and delete until two consecutive empty long polls; returns the messages seen."""
    seen: list = []
    misses = 0
    deadline = time.monotonic() + budget_s
    while misses < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still non-empty after {budget_s}s; {len(seen)} read")
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        misses = 0 if msgs else misses + 1
        for msg in msgs:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO retry whose body holds a character outside the XML set is refused even though its
    dedup id is already live; the valid retry beside it is absorbed and one original copy stays.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-badretry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    body = f"payload-{name}"
    common = {"QueueUrl": url, "MessageGroupId": "accounts", "MessageDeduplicationId": "txn-1"}
    accepted = sqs.send_message(MessageBody=body, **common)

    got = _refusal(lambda: sqs.send_message(MessageBody="pay\x00load", **common))
    want = ("InvalidMessageContents",
            f"Invalid binary character '#x0' was found in the message body, the set of allowed "
            f"characters is {_XML_CHARS}.")
    assert got == want, f"invalid retry under a live dedup id gave {got!r}, expected {want!r}"

    neighbour = sqs.send_message(MessageBody=body, **common)
    assert neighbour["MessageId"] == accepted["MessageId"], (
        f"valid retry returned MessageId {neighbour['MessageId']!r}, expected the original"
    )

    seen = _collect(sqs, url)
    assert [m["Body"] for m in seen] == [body], (
        f"queue held {[m['Body'] for m in seen]!r}, expected only the original {body!r}"
    )
    assert seen[0]["MessageId"] == accepted["MessageId"], "the kept message is not the original send"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
