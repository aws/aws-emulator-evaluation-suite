"""standard-queue-ignores-a-reused-receive-request-attempt-id."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-ignores-a-reused-receive-request-attempt-id"
GROUP = "receive"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_ATTEMPT = "attempt-reused-on-a-standard-queue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_with_attempt(sqs, url, ctx) -> dict:
    """Receive one message under the fixed attempt id, hiding it; raise if none arrives."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(40.0, (40.0 if left is None else left) - 10.0))
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2, VisibilityTimeout=120,
            ReceiveRequestAttemptId=_ATTEMPT,
        ).get("Messages", [])
        if got:
            return got[0]
    raise AssertionError("no message was received under the reused attempt id")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue ReceiveRequestAttemptId has no deduplicating effect: a second receive
    under the same id delivers the other message instead of replaying the in-flight one.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-stdattempt-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sent = {
        sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]: body
        for body in ("standard-first", "standard-second")
    }
    assert len(sent) == 2, f"two sends returned {len(sent)} distinct MessageIds"

    first = _receive_with_attempt(sqs, url, ctx)
    second = _receive_with_attempt(sqs, url, ctx)
    assert first["MessageId"] in sent and second["MessageId"] in sent, (
        f"received bodies {first['Body']!r} and {second['Body']!r} were not the ones sent"
    )
    assert first["MessageId"] != second["MessageId"], (
        f"the reused attempt id replayed {first['Body']!r} instead of delivering the other message"
    )
    assert {first["Body"], second["Body"]} == set(sent.values()), (
        f"bodies {first['Body']!r}, {second['Body']!r} do not match the sent pair"
    )

    for msg in (first, second):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + 90.0
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        counts = (attrs.get(names[0]), attrs.get(names[1]))
        if counts == ("0", "0"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counters never reached (visible 0, in flight 0): {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
