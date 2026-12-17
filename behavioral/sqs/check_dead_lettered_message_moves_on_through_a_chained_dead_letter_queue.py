"""dead-lettered-message-moves-on-through-a-chained-dead-letter-queue."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'dead-lettered-message-moves-on-through-a-chained-dead-letter-queue'
GROUP = 'dead-letter'
SERVICES = ['sqs']

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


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


def _queue(ctx, sqs, label: str, attributes: dict) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-chain-{label}-"),
                           Attributes=attributes, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def _redrive(target_arn: str) -> dict:
    return {"RedrivePolicy": json.dumps({"deadLetterTargetArn": target_arn, "maxReceiveCount": 1})}


def _exhaust(sqs, url: str, budget_s: float = 90.0) -> list[str]:
    """Receive with no visibility hold until the queue has handed out and then lost its message.

    Returns the MessageIds received; each receive counts toward the queue's maxReceiveCount.
    """
    ids: list[str] = []
    quiet = 0
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and quiet < 2:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                  VisibilityTimeout=0).get("Messages", [])
        ids.extend(m["MessageId"] for m in got)
        quiet = quiet + 1 if not got and ids else 0
    return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dead-letter queue with its own redrive policy passes an exhausted message on to the next
    queue: the message reaches the end of the chain intact, naming the last queue it left.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    last_url, last_arn = _queue(ctx, sqs, "last", {})
    middle_url, middle_arn = _queue(ctx, sqs, "middle", _redrive(last_arn))
    first_url, _ = _queue(ctx, sqs, "first", _redrive(middle_arn))

    body = f"poison work item {uuid.uuid4().hex}"
    sent = sqs.send_message(QueueUrl=first_url, MessageBody=body)["MessageId"]

    from_first = _exhaust(sqs, first_url)
    assert set(from_first) == {sent}, (
        f"the first queue must hand out only its one message before moving it on: "
        f"received {from_first!r}, sent {sent!r}")
    from_middle = _exhaust(sqs, middle_url)
    assert set(from_middle) == {sent}, (
        f"the middle dead-letter queue must hold only the moved message before passing it on: "
        f"received {from_middle!r}")

    arrived = []
    deadline = time.monotonic() + 60
    while not arrived and time.monotonic() < deadline:
        arrived = sqs.receive_message(
            QueueUrl=last_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            MessageSystemAttributeNames=["DeadLetterQueueSourceArn"],
        ).get("Messages", [])
    got = [(m["MessageId"], m["Body"], m.get("Attributes", {}).get("DeadLetterQueueSourceArn"))
           for m in arrived]
    assert got == [(sent, body, middle_arn)], (
        f"the end of the chain must hold the original message with its MessageId and body, naming "
        f"the middle queue as its source: got {got!r}")
    sqs.delete_message(QueueUrl=last_url, ReceiptHandle=arrived[0]["ReceiptHandle"])

    for label, url in (("first", first_url), ("middle", middle_url), ("last", last_url)):
        left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        assert left == [], f"the {label} queue still holds {[m['Body'] for m in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
