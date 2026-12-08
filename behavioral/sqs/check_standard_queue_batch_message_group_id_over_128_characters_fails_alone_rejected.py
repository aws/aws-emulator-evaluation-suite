"""standard-queue-batch-message-group-id-over-128-characters-fails-alone-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-message-group-id-over-128-characters-fails-alone-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]

_AT_LIMIT = "t" * 128
_OVER_LIMIT = "t" * 129
# The batch entry's message is the bare rule, without the value or a trailing period.
_WANT_MESSAGE = (
    "MessageGroupId can only include alphanumeric and punctuation characters. 1 to 128 in length"
)


def _gone_ok(undo, *not_found: str):
    """Wrap a delete so that only the queue's own not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _batch(sqs, url: str, entries: list[dict]) -> dict:
    """SendMessageBatch that answers 200; a request-level refusal fails the check, quoting it."""
    try:
        return sqs.send_message_batch(QueueUrl=url, Entries=entries)
    except ClientError as exc:
        raise AssertionError(
            f"SendMessageBatch was refused as a whole instead of per entry: "
            f"{exc.response['Error']!r}"
        ) from exc


def _take_all(sqs, url: str, want: int, budget_s: float) -> dict[str, str]:
    """Body -> MessageGroupId of every message, received and deleted until two polls are empty."""
    found: dict[str, str] = {}
    quiet = 0
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and (len(found) < want or quiet < 2):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        quiet = 0 if got else quiet + 1
        for m in got:
            found[m["Body"]] = m.get("Attributes", {}).get("MessageGroupId", "")
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue, a SendMessageBatch entry whose MessageGroupId is 129 characters fails on
    its own while a 128-character sibling is enqueued and carries its group id to the consumer.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    nonce = uuid.uuid4().hex[:10]
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sqs-stdgroup-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )

    at_body, over_body = f"group-at-limit-{nonce}", f"group-over-limit-{nonce}"
    resp = _batch(sqs, url, [
        {"Id": "at", "MessageBody": at_body, "MessageGroupId": _AT_LIMIT},
        {"Id": "over", "MessageBody": over_body, "MessageGroupId": _OVER_LIMIT},
    ])
    assert [e["Id"] for e in resp.get("Successful", [])] == ["at"], (
        f"only the 128-character group id should be accepted; Successful was "
        f"{resp.get('Successful')!r}"
    )
    want_failed = [("over", "InvalidParameterValue", _WANT_MESSAGE, True)]
    failed = [(f["Id"], f["Code"], f["Message"], f["SenderFault"]) for f in resp.get("Failed", [])]
    assert failed == want_failed, (
        f"the 129-character group id should fail alone as a sender fault; Failed was {failed!r}"
    )

    # Independent read: only the at-limit entry reached the queue, with its group id intact.
    found = _take_all(sqs, url, 1, budget_s=60.0)
    assert found == {at_body: _AT_LIMIT}, (
        f"the queue should hold only the at-limit message with its 128-character group id; got "
        f"{ {b: len(g) for b, g in found.items()}!r} (body -> group id length)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
