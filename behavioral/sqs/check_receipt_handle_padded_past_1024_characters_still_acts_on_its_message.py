"""receipt-handle-padded-past-1024-characters-still-acts-on-its-message."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receipt-handle-padded-past-1024-characters-still-acts-on-its-message"
GROUP = "receipt-handles"
SERVICES = ["sqs"]

_HIDE_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_all(sqs, url: str, want: int, budget_s: float = 60.0) -> dict:
    """Body -> receipt handle for ``want`` distinct messages, each hidden for ``_HIDE_S``."""
    deadline = time.monotonic() + budget_s
    got: dict = {}
    while len(got) < want:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                     VisibilityTimeout=_HIDE_S).get("Messages", []):
            got[m["Body"]] = m["ReceiptHandle"]
        if len(got) < want and time.monotonic() > deadline:
            raise AssertionError(f"received {sorted(got)!r} after {budget_s}s, wanted {want}")
    return got


def _counts(sqs, url: str) -> tuple:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A real receipt handle with characters appended past 1,024 still names its message:
    ChangeMessageVisibility with a 1,025-character form makes it visible again, and
    DeleteMessage with a 2,048-character form removes it, so the queue drains to empty.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-rhpad-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    reshown, removed = "reshown-by-padded-handle", "removed-by-padded-handle"
    for body in (reshown, removed):
        sqs.send_message(QueueUrl=url, MessageBody=body)
    handles = _receive_all(sqs, url, 2)

    short = handles[reshown]
    widened = short + "x" * (1025 - len(short))
    assert len(widened) == 1025, f"padded handle is {len(widened)} characters"
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=widened, VisibilityTimeout=0)

    # Only the message whose visibility was cleared can come back inside its hide window.
    back = _receive_all(sqs, url, 1)
    assert set(back) == {reshown}, f"after clearing visibility the queue returned {sorted(back)!r}"

    long_form = handles[removed] + "x" * (2048 - len(handles[removed]))
    assert len(long_form) == 2048, f"padded handle is {len(long_form)} characters"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=long_form)
    sqs.delete_message(QueueUrl=url, ReceiptHandle=back[reshown])

    # Undeleted, the second message would stay in flight for its whole hide window.
    deadline = time.monotonic() + 120
    while True:
        counts = _counts(sqs, url)
        if counts == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still counts {counts!r} (visible, in flight) after 120s")
        time.sleep(3)
    late = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get(
        "Messages", [])
    assert late == [], f"a drained queue returned {[m['Body'] for m in late]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
