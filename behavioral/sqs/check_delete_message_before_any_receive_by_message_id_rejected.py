"""delete-message-before-any-receive-by-message-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-before-any-receive-by-message-id-rejected"
GROUP = "receipt-handles"
SERVICES = ["sqs"]


def _drop_queue(sqs, url):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _receive(sqs, url):
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, VisibilityTimeout=60,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    return msgs


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A sent message cannot be deleted before it is received: DeleteMessage given its MessageId is
    refused, and the message's first receive still finds it, so only a receipt handle deletes.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-delbyid-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    body = "order-ready-for-pickup"
    message_id = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", message_id), (
        f"SendMessage returned MessageId {message_id!r}, not a UUID"
    )

    got = _refusal(lambda: sqs.delete_message(QueueUrl=url, ReceiptHandle=message_id))
    assert got == (
        "ReceiptHandleIsInvalid", "The input receipt handle is invalid."
    ), f"DeleteMessage given the MessageId of an unreceived message gave {got!r}"

    # The message survived and this is its first receive.
    deadline = time.monotonic() + 60
    msgs = _receive(sqs, url)
    while not msgs:
        assert time.monotonic() < deadline, "the message sent before the refused delete never arrived"
        msgs = _receive(sqs, url)
    assert [(m["MessageId"], m["Body"]) for m in msgs] == [(message_id, body)], (
        f"after the refused delete the queue held {[(m['MessageId'], m['Body']) for m in msgs]!r}"
    )
    assert msgs[0]["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"receive count was {msgs[0]['Attributes']!r}, expected the first receive"
    )

    # The receipt handle from that receive deletes it: the in-flight count drains to zero while the
    # 60 s visibility timeout would still be holding an undeleted message.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=msgs[0]["ReceiptHandle"])
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + 45
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
        if counts == empty:
            break
        assert time.monotonic() < deadline, f"after the receipt-handle delete the queue reports {counts!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
