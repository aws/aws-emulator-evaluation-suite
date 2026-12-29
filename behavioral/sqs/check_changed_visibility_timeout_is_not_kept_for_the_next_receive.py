"""changed-visibility-timeout-is-not-kept-for-the-next-receive."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "changed-visibility-timeout-is-not-kept-for-the-next-receive"
GROUP = "visibility"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_QUEUE_TIMEOUT_S = 10
_LONG_CHANGE_S = 900
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _take(sqs, url, budget_s: float) -> dict:
    """The first message a long-polling receive (no per-call timeout) hands out within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, WaitTimeSeconds=2, MessageSystemAttributeNames=["ApproximateReceiveCount"]
        ).get("Messages", [])
        if msgs:
            return msgs[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message became receivable within {budget_s:.0f}s")


# timing:real-time — visibility: 10 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibility.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A timeout set by ChangeMessageVisibility applies to that receive only: the next receive hides
    the message for the queue's VisibilityTimeout again, not for the last value the message was given.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibility.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-vtrevert-")
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"VisibilityTimeout": str(_QUEUE_TIMEOUT_S)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    off = ctx.published_url_mismatch(
        url, labels=("sqs", ctx.region), path=rf"/{ctx.account}/{re.escape(name)}"
    )
    assert off is None, f"CreateQueue returned a QueueUrl not of the queue's form: {off}"

    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(30.0, min(120.0, (left - 60) / 3))

    sent_id = sqs.send_message(QueueUrl=url, MessageBody="visibility-revert")["MessageId"]
    assert isinstance(sent_id, str) and re.fullmatch(_UUID, sent_id), (
        f"SendMessage returned a MessageId that is not a UUID: {sent_id!r}"
    )
    first = _take(sqs, url, budget)
    assert first["MessageId"] == sent_id, "the first receive returned a message the check never sent"
    handle = first["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, (
        f"the first receive returned a ReceiptHandle that is not a string of 1 to 1024 characters: "
        f"{type(handle).__name__} of length {len(handle) if isinstance(handle, str) else 'n/a'}"
    )

    # Lengthen this receive's window, then release it; neither value belongs to the message.
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=_LONG_CHANGE_S
    )
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=0
    )
    second = _take(sqs, url, budget)
    assert second["MessageId"] == sent_id, "the released message did not come back"

    # Hidden right after the second receive: the last value set, 0, was not kept.
    early = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=2).get("Messages", [])
    assert early == [], (
        f"the message was receivable again right after its second receive; got {len(early)} message(s) "
        f"instead of a {_QUEUE_TIMEOUT_S}s hide from the queue's VisibilityTimeout"
    )

    # Back after the queue's window, long before the 900 s once set on the first receive.
    third = _take(sqs, url, budget)
    assert third["MessageId"] == sent_id, "a message the check never sent reappeared"
    count = int(third["Attributes"]["ApproximateReceiveCount"])
    assert count >= 3, f"the third delivery reports ApproximateReceiveCount {count}, expected at least 3"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=third["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
