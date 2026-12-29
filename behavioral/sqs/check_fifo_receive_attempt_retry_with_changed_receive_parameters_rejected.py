"""fifo-receive-attempt-retry-with-changed-receive-parameters-rejected."""
from __future__ import annotations

from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-attempt-retry-with-changed-receive-parameters-rejected"
GROUP = "receive-attempt"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the retry to be refused, but it returned {result!r}")


def _message_id(value, what: str) -> str:
    """A MessageId as documented: a non-empty string of at most 100 characters."""
    assert isinstance(value, str) and 0 < len(value) <= 100, f"{what} had MessageId {value!r}"
    return value


def _one(resp: dict, what: str) -> dict:
    msgs = resp.get("Messages", [])
    assert len(msgs) == 1, f"{what} returned {len(msgs)} message(s): {msgs!r}"
    return msgs[0]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO receive retried under the same ReceiveRequestAttemptId must repeat its parameters: a
    retry asking for more messages or another visibility timeout is refused and takes nothing,
    while the identical retry keeps replaying the original message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-attparam-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true",
                    "VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert urlparse(url).path == f"/{ctx.account}/{name}", f"CreateQueue answered the URL {url!r}"

    sent_ids = {}
    for body in ("first-in-group", "second-in-group"):
        sent = sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="orders")
        sent_ids[body] = _message_id(sent.get("MessageId"), f"the SendMessage of {body!r}")

    attempt = ctx.unique_name("attempt-")
    first = _one(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                     ReceiveRequestAttemptId=attempt), "the first receive")
    handle = first["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, f"receipt handle was {handle!r}"
    assert first["Body"] == "first-in-group", f"the group head came back as {first['Body']!r}"
    assert _message_id(first.get("MessageId"), "the first receive") == sent_ids["first-in-group"], (
        "the group head's first receive did not carry the id SendMessage returned"
    )

    replay = _one(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                      ReceiveRequestAttemptId=attempt), "the identical retry")
    assert replay["MessageId"] == first["MessageId"], (
        f"the identical retry returned {replay['Body']!r}, not a replay of the group head"
    )

    want = (
        "InvalidParameterValue",
        f"Value {attempt} for parameter receiveRequestDeduplicationId is invalid. "
        "Reason: receiveRequestDeduplicationId is invalid.",
    )
    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                               ReceiveRequestAttemptId=attempt))
    assert got == want, f"the retry asking for 10 messages answered {got!r}, expected {want!r}"
    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                               VisibilityTimeout=30,
                                               ReceiveRequestAttemptId=attempt))
    assert got == want, f"the retry with VisibilityTimeout=30 answered {got!r}, expected {want!r}"

    again = _one(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                     ReceiveRequestAttemptId=attempt),
                 "the identical retry after the refusals")
    assert again["MessageId"] == first["MessageId"], (
        "after the refused retries the identical retry no longer replayed the original receive"
    )

    # The refused retries handed out nothing: once the head is deleted, its successor arrives
    # on its first receive.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])
    nxt = _one(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageSystemAttributeNames=["ApproximateReceiveCount"]),
               "the receive after deleting the head")
    assert nxt["Body"] == "second-in-group", f"the next message was {nxt['Body']!r}"
    nxt_id = _message_id(nxt.get("MessageId"), "the successor's receive")
    assert nxt_id == sent_ids["second-in-group"], (
        "the successor's receive did not carry the id SendMessage returned"
    )
    count = nxt["Attributes"]["ApproximateReceiveCount"]
    assert count == "1", f"the successor's receive count was {count!r}; a refused retry took it"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=nxt["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
