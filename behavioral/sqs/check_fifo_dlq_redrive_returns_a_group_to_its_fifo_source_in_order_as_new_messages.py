"""fifo-dlq-redrive-returns-a-group-to-its-fifo-source-in-order-as-new-messages."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-dlq-redrive-returns-a-group-to-its-fifo-source-in-order-as-new-messages"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_GROUP_ID = "ledger-7"
_BODIES = ["entry-alpha", "entry-bravo", "entry-charlie"]
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fifo(ctx, sqs, name: str, **attrs: str) -> str:
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true", **attrs}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    return url


def _counts(sqs, url: str) -> tuple[str, str]:
    a = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return a["ApproximateNumberOfMessages"], a["ApproximateNumberOfMessagesNotVisible"]


def _poll(ctx, read, want, what: str, budget_s: float = 120.0):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(budget_s, max(left - 30, 5))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Redriving a FIFO dead-letter queue to its FIFO source returns a group's messages in their
    original order, still in their group, as new messages that start a fresh receive count.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-configure-dead-letter-queue-redrive.html
    """
    sqs = ctx.client("sqs")
    dlq_url = _fifo(ctx, sqs, ctx.unique_name("sim2real-fredr-dlq-") + ".fifo")
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    policy = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})
    src_url = _fifo(ctx, sqs, ctx.unique_name("sim2real-fredr-src-") + ".fifo",
                    RedrivePolicy=policy)

    sent_ids = []
    for i, body in enumerate(_BODIES):
        sent = sqs.send_message(QueueUrl=src_url, MessageBody=body, MessageGroupId=_GROUP_ID,
                                MessageDeduplicationId=f"seed-{i}")
        assert isinstance(sent.get("MessageId"), str) and _UUID.match(sent["MessageId"]), (
            f"SendMessage {i} returned MessageId {sent.get('MessageId')!r}, not a UUID"
        )
        sent_ids.append(sent["MessageId"])
    assert len(set(sent_ids)) == len(_BODIES), f"{len(set(sent_ids))} distinct ids for 3 sends"

    first = sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                VisibilityTimeout=0).get("Messages", [])
    assert [m["Body"] for m in first] == _BODIES, (
        f"first receive from the source returned {[m['Body'] for m in first]!r}, sent {_BODIES!r}"
    )

    # Each message has used its one allowed receive; the next receive attempts move them aside.
    def _dead_lettered():
        sqs.receive_message(QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        return _counts(sqs, dlq_url)

    _poll(ctx, _dead_lettered, ("3", "0"), "dead-letter queue (visible, in flight)")
    _poll(ctx, lambda: _counts(sqs, src_url), ("0", "0"), "source queue after the move")

    handle = sqs.start_message_move_task(SourceArn=dlq_arn).get("TaskHandle")
    assert isinstance(handle, str) and re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", handle), (
        f"StartMessageMoveTask returned TaskHandle of type {type(handle).__name__}, "
        f"length {len(handle) if isinstance(handle, str) else 0}, not an opaque token"
    )

    # The dead-letter queue is new, so the one task it lists is the one just started; a finished
    # task no longer lists its handle, so the listing must hold exactly one task.
    def _task():
        rows = sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10).get("Results", [])
        assert len(rows) <= 1, f"the new dead-letter queue lists {len(rows)} move tasks"
        if not rows or rows[0]["Status"] == "RUNNING":
            return None
        return rows[0]["Status"], rows[0].get("ApproximateNumberOfMessagesMoved")

    _poll(ctx, _task, ("COMPLETED", 3), "message move task (status, moved)", budget_s=300.0)

    back = sqs.receive_message(
        QueueUrl=src_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
        MessageSystemAttributeNames=["MessageGroupId", "ApproximateReceiveCount"],
    ).get("Messages", [])
    assert [m["Body"] for m in back] == _BODIES, (
        f"redriven group came back as {[m['Body'] for m in back]!r}, expected {_BODIES!r} in order"
    )
    groups = {m["Attributes"].get("MessageGroupId") for m in back}
    assert groups == {_GROUP_ID}, f"redriven messages carry groups {sorted(map(str, groups))!r}"
    counts = [m["Attributes"].get("ApproximateReceiveCount") for m in back]
    assert counts == ["1", "1", "1"], f"redriven messages report receive counts {counts!r}"
    reused = [m["MessageId"] for m in back if m["MessageId"] in sent_ids]
    assert reused == [], f"{len(reused)} redriven message(s) kept an original MessageId"
    assert len({m["MessageId"] for m in back}) == 3, "redriven messages share a MessageId"

    for m in back:
        sqs.delete_message(QueueUrl=src_url, ReceiptHandle=m["ReceiptHandle"])
    _poll(ctx, lambda: _counts(sqs, dlq_url), ("0", "0"), "dead-letter queue after the redrive")
    _poll(ctx, lambda: _counts(sqs, src_url), ("0", "0"), "source queue after deleting the group")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
