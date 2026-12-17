"""fifo-group-stays-held-until-a-ten-entry-delete-batch-releases-its-next-message."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-group-stays-held-until-a-ten-entry-delete-batch-releases-its-next-message"
GROUP = "fifo"
SERVICES = ["sqs"]

_TOO_MANY = "AWS.SimpleQueueService.TooManyEntriesInBatchRequest"
_TOO_MANY_MSG = "Maximum number of entries per request are 10. You have sent 11."


def _refusal(fn) -> tuple:
    """The (Code, Message) ``fn()`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO group whose head is in flight hands out nothing behind it; an 11-entry
    DeleteMessageBatch is refused and keeps the head held, and a 10-entry one releases the next.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessageBatch.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-fifodel10-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true",
                    "VisibilityTimeout": "300"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    # Ten groups of one message each, then a second message behind the head of group g0.
    heads = [f"head-of-g{i}" for i in range(10)]
    sent = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": f"s{i}", "MessageBody": b, "MessageGroupId": f"g{i}"}
        for i, b in enumerate(heads)])
    assert len(sent.get("Successful", [])) == 10 and not sent.get("Failed"), (
        f"the 10-entry send answered Failed {sent.get('Failed')!r}"
    )
    tail = "second-of-g0"
    sqs.send_message(QueueUrl=url, MessageBody=tail, MessageGroupId="g0")

    # One message per receive: each group's head is the only message of it not held back.
    first = []
    for _ in heads:
        first += sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                     WaitTimeSeconds=20).get("Messages", [])
    assert sorted(m["Body"] for m in first) == sorted(heads), (
        f"ten one-message receives returned {sorted(m['Body'] for m in first)!r}, "
        f"expected the ten group heads"
    )

    handles = [{"Id": f"d{i}", "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(first)]
    extra = {"Id": "d10", "ReceiptHandle": first[0]["ReceiptHandle"]}
    got = _refusal(lambda: sqs.delete_message_batch(QueueUrl=url, Entries=handles + [extra]))
    assert got == (_TOO_MANY, _TOO_MANY_MSG), f"the 11-entry DeleteMessageBatch answered {got!r}"

    # The heads stay in flight for 300 s, so g0 stays held unless the refused batch deleted them.
    held = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=5).get("Messages", [])
    assert held == [], (
        f"after the refused batch the held groups handed out {[m['Body'] for m in held]!r}"
    )

    done = sqs.delete_message_batch(QueueUrl=url, Entries=handles)
    assert sorted(e["Id"] for e in done.get("Successful", [])) == sorted(h["Id"] for h in handles), (
        f"the 10-entry DeleteMessageBatch answered Successful {done.get('Successful')!r}, "
        f"Failed {done.get('Failed')!r}"
    )
    assert not done.get("Failed"), f"the 10-entry DeleteMessageBatch had Failed {done['Failed']!r}"

    nxt = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                              WaitTimeSeconds=20).get("Messages", [])
    assert [m["Body"] for m in nxt] == [tail], (
        f"after the heads were deleted the queue handed out {[m['Body'] for m in nxt]!r}, "
        f"expected only {tail!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=nxt[0]["ReceiptHandle"])

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
