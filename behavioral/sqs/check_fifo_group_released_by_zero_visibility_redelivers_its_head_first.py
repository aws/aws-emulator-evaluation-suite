"""fifo-group-released-by-zero-visibility-redelivers-its-head-first."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-group-released-by-zero-visibility-redelivers-its-head-first"
GROUP = "fifo-ordering"
SERVICES = ["sqs"]

GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
# Long enough that no natural expiry can release the held group while the check runs.
HOLD_S = 600


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_one(sqs, url: str, wait_s: int) -> list:
    resp = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=wait_s,
        MessageSystemAttributeNames=["MessageGroupId", "ApproximateReceiveCount"],
    )
    return resp.get("Messages", [])


def _poll_one(sqs, url: str, budget_s: float) -> dict:
    """The next message delivered within ``budget_s``; raises when none arrives."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _receive_one(sqs, url, 2)
        if got:
            return got[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message was delivered within {budget_s}s")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO group stays held while its head is in flight, and resetting the head's visibility to 0
    releases it: the same head comes back first, and the next message only after it is deleted.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifohead-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": str(HOLD_S)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *GONE_QUEUE))

    held, other = "held-group", "control-group"
    sent = {}
    for body, group in (("held-1", held), ("held-2", held), ("control-1", other)):
        resp = sqs.send_message(
            QueueUrl=url, MessageBody=body, MessageGroupId=group,
            MessageDeduplicationId=body,
        )
        sent[body] = resp["MessageId"]

    # Order holds only within a group, so the two groups' heads may arrive in either order; the
    # held group's second message must not arrive while its head is in flight.
    heads = {}
    deadline = time.monotonic() + 30
    while len(heads) < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {sorted(heads)!r} were delivered within 30s")
        for msg in _receive_one(sqs, url, 2):
            assert msg["Body"] != "held-2", (
                "the held group delivered its second message before its head was deleted"
            )
            assert msg["Body"] not in heads, f"{msg['Body']!r} was delivered again while in flight"
            assert msg["MessageId"] == sent[msg["Body"]], (
                f"the delivered {msg['Body']!r} carries a MessageId other than its send's"
            )
            heads[msg["Body"]] = msg
    head, control = heads["held-1"], heads["control-1"]

    # The other group delivered while the head was in flight: the queue is not stalled.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=control["ReceiptHandle"])

    blocked = _receive_one(sqs, url, 5)
    assert blocked == [], (
        f"the held group delivered {[m['Body'] for m in blocked]!r} while its head was in flight"
    )

    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=head["ReceiptHandle"], VisibilityTimeout=0
    )
    again = _poll_one(sqs, url, 30)
    assert again["Body"] == "held-1" and again["MessageId"] == sent["held-1"], (
        f"after the visibility reset the group delivered {again['Body']!r}, expected its head again"
    )
    count = again["Attributes"]["ApproximateReceiveCount"]
    assert count == "2", f"the redelivered head reports ApproximateReceiveCount {count!r}, expected '2'"
    assert again["Attributes"]["MessageGroupId"] == held, (
        f"the redelivered head names group {again['Attributes']['MessageGroupId']!r}"
    )

    still = _receive_one(sqs, url, 5)
    assert still == [], (
        f"the redelivered head did not re-hold its group: {[m['Body'] for m in still]!r} arrived"
    )

    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])
    nxt = _poll_one(sqs, url, 30)
    assert nxt["Body"] == "held-2" and nxt["MessageId"] == sent["held-2"], (
        f"after the head was deleted the group delivered {nxt['Body']!r}, expected its second message"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=nxt["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
