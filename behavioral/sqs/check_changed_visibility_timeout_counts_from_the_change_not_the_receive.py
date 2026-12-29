"""changed-visibility-timeout-counts-from-the-change-not-the-receive."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "changed-visibility-timeout-counts-from-the-change-not-the-receive"
GROUP = "visibility"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_QUEUE_TIMEOUT_S = 600
_HELD_BEFORE_CHANGE_S = 20
_NEW_TIMEOUT_S = 30
_HOLD_AFTER_CHANGE_S = 20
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


def _stays_hidden(sqs, url, until: float, what: str) -> None:
    """Long-poll until the monotonic instant ``until``; any message handed out fails the check."""
    while time.monotonic() < until:
        wait = max(1, min(5, int(until - time.monotonic())))
        msgs = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=wait).get("Messages", [])
        assert msgs == [], f"the message was receivable {what}"


# timing:real-time — visibility: 30 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibility.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """ChangeMessageVisibility's new timeout counts from the call, not from the receive: a message
    given 30 s twenty seconds after its receive stays hidden past receive + 30 s and then returns.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibility.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-vtfromcall-")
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

    sent_id = sqs.send_message(QueueUrl=url, MessageBody="visibility-from-call")["MessageId"]
    assert isinstance(sent_id, str) and re.fullmatch(_UUID, sent_id), (
        f"SendMessage returned a MessageId that is not a UUID: {sent_id!r}"
    )
    deadline = time.monotonic() + 60
    taken: list = []
    while not taken:
        assert time.monotonic() < deadline, "the sent message was never received"
        taken = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5).get("Messages", [])
    received_at = time.monotonic()
    assert taken[0]["MessageId"] == sent_id, "the receive returned a message the check never sent"
    handle = taken[0]["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, (
        f"the receive returned a ReceiptHandle that is not a string of 1 to 1024 characters: "
        f"{type(handle).__name__} of length {len(handle) if isinstance(handle, str) else 'n/a'}"
    )

    # Under the queue's own timeout the message stays hidden while the change is pending.
    _stays_hidden(sqs, url, received_at + _HELD_BEFORE_CHANGE_S,
                  f"within {_HELD_BEFORE_CHANGE_S}s of a receive under a {_QUEUE_TIMEOUT_S}s timeout")
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=handle, VisibilityTimeout=_NEW_TIMEOUT_S
    )
    changed_at = time.monotonic()

    # Counted from the receive, the message would be back about 10 s after the change.
    _stays_hidden(sqs, url, changed_at + _HOLD_AFTER_CHANGE_S,
                  f"within {_HOLD_AFTER_CHANGE_S}s of a change to {_NEW_TIMEOUT_S}s, "
                  f"so the new timeout ran from the receive rather than the call")

    # The wait ends long before the queue's own timeout would return an unchanged message.
    left = ctx.time_left()
    left = 300.0 if left is None else left
    back_by = min(
        time.monotonic() + max(30.0, min(120.0, left - 30)),
        received_at + _QUEUE_TIMEOUT_S - 60,
    )
    again: list = []
    while not again:
        assert time.monotonic() < back_by, (
            f"the message never returned after its {_NEW_TIMEOUT_S}s timeout from the change, "
            f"so the change did not replace the queue's {_QUEUE_TIMEOUT_S}s timeout"
        )
        again = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5).get("Messages", [])
    assert again[0]["MessageId"] == sent_id, "a message the check never sent reappeared"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
