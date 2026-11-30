"""receive-message-ignores-a-system-attribute-name-outside-the-enum."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-message-ignores-a-system-attribute-name-outside-the-enum"
GROUP = "message-attributes"
SERVICES = ["sqs"]

# A queue attribute name, which is not one of the message system attribute names.
_FOREIGN_NAME = "QueueArn"
_RECEIVE_DEADLINE_S = 60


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


def _take(sqs, url: str, names: list[str], message_id: str) -> dict:
    """Long-poll until the message ``message_id`` is delivered, asking for system ``names``."""
    deadline = time.monotonic() + _RECEIVE_DEADLINE_S
    while time.monotonic() < deadline:
        got = sqs.receive_message(
            QueueUrl=url, MessageSystemAttributeNames=names, WaitTimeSeconds=5,
            VisibilityTimeout=60,
        ).get("Messages", [])
        if got:
            assert got[0]["MessageId"] == message_id, (
                f"received MessageId {got[0]['MessageId']!r}, the queue holds only {message_id!r}"
            )
            return got[0]
    raise AssertionError(f"message {message_id!r} was not delivered within {_RECEIVE_DEADLINE_S}s")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReceiveMessage naming a system attribute outside the message attribute names still delivers,
    returning only the valid names asked for; each such receive counts toward ApproximateReceiveCount.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sysattr-foreign-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    sent = sqs.send_message(QueueUrl=url, MessageBody="foreign system attribute name")
    mid = sent["MessageId"]

    first = _take(sqs, url, ["ApproximateReceiveCount", _FOREIGN_NAME], mid)
    assert first.get("Attributes") == {"ApproximateReceiveCount": "1"}, (
        f"a receive naming ApproximateReceiveCount and {_FOREIGN_NAME} returned attributes "
        f"{first.get('Attributes')!r}"
    )
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=first["ReceiptHandle"], VisibilityTimeout=0)

    second = _take(sqs, url, [_FOREIGN_NAME], mid)
    assert not second.get("Attributes"), (
        f"a receive naming only {_FOREIGN_NAME} returned attributes {second.get('Attributes')!r}"
    )
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=second["ReceiptHandle"], VisibilityTimeout=0)

    third = _take(sqs, url, ["ApproximateReceiveCount"], mid)
    assert third.get("Attributes") == {"ApproximateReceiveCount": "3"}, (
        f"after two earlier deliveries the third receive reported {third.get('Attributes')!r}"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=third["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
