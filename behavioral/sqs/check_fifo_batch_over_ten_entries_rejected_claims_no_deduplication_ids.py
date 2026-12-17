"""fifo-batch-over-ten-entries-rejected-claims-no-deduplication-ids."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-over-ten-entries-rejected-claims-no-deduplication-ids"
GROUP = "limits"
SERVICES = ["sqs"]

_GROUP_ID = "ordered-group"
_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call AWS refuses that succeeds fails."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"an 11-entry SendMessageBatch was accepted: {answer!r}")


def _delete_queue(sqs, url):
    """Delete the queue; only the queue's own not-found code means it is already gone."""

    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise

    return undo


def _entries(prefix: str, count: int) -> list[dict]:
    """``count`` entries of one message group whose dedup ids repeat across prefixes."""
    return [
        {
            "Id": f"{prefix}-{n}",
            "MessageBody": f"{prefix} body {n}",
            "MessageGroupId": _GROUP_ID,
            "MessageDeduplicationId": f"token-{n:02d}",
        }
        for n in range(count)
    ]


def _receive_in_order(sqs, url, want: int, budget_s: float) -> list[str]:
    """Bodies in the order the group hands them out, deleting each, until ``want`` or the budget."""
    bodies: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want and time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", [])
        for msg in got:
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a FIFO queue an 11-entry SendMessageBatch is refused whole and claims none of its
    deduplication ids: 10 entries reusing the first ten are then all delivered, in batch order,
    and a message reusing the eleventh entry's id is delivered after them.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name() + ".fifo"
    url = sqs.create_queue(QueueName=name, Attributes={"FifoQueue": "true"})["QueueUrl"]
    ctx.on_cleanup(_delete_queue(sqs, url))

    code, message = _refusal(
        lambda: sqs.send_message_batch(QueueUrl=url, Entries=_entries("refused", 11))
    )
    assert (code, message) == (
        "AWS.SimpleQueueService.TooManyEntriesInBatchRequest",
        "Maximum number of entries per request are 10. You have sent 11.",
    ), f"the 11-entry FIFO batch was refused with {(code, message)!r}"

    depth = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert (depth["ApproximateNumberOfMessages"], depth["ApproximateNumberOfMessagesNotVisible"]) == (
        "0",
        "0",
    ), f"the refused batch left messages on the queue: {depth!r}"

    # The legal neighbour: 10 entries reusing the refused batch's first ten dedup ids. Had the
    # refused batch claimed them, these would be accepted but never delivered.
    accepted = _entries("accepted", 10)
    resp = sqs.send_message_batch(QueueUrl=url, Entries=accepted)
    assert not resp.get("Failed"), f"the 10-entry FIFO batch reported failures {resp['Failed']!r}"
    ok_ids = sorted(e["Id"] for e in resp["Successful"])
    assert ok_ids == sorted(e["Id"] for e in accepted), (
        f"the 10-entry FIFO batch acknowledged Ids {ok_ids!r}"
    )

    bodies = _receive_in_order(sqs, url, want=10, budget_s=40)
    expected = [e["MessageBody"] for e in accepted]
    assert bodies == expected, (
        f"expected the ten accepted bodies in batch order {expected!r}, received {bodies!r}"
    )

    # The over-limit entry's own id: had the refused batch claimed it, this send would be
    # acknowledged but its message never delivered.
    last = _entries("refused", 11)[10]
    sqs.send_message(
        QueueUrl=url,
        MessageBody="eleventh id body",
        MessageGroupId=_GROUP_ID,
        MessageDeduplicationId=last["MessageDeduplicationId"],
    )
    tail = _receive_in_order(sqs, url, want=1, budget_s=20)
    assert tail == ["eleventh id body"], (
        f"a message reusing the eleventh entry's deduplication id was not delivered: {tail!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
