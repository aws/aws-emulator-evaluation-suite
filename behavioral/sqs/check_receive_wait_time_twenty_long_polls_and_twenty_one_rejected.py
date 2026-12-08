"""receive-wait-time-twenty-long-polls-and-twenty-one-rejected."""
from __future__ import annotations

import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-wait-time-twenty-long-polls-and-twenty-one-rejected"
GROUP = "long-polling"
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ReceiveMessage accepts WaitTimeSeconds up to 20 and long-polls a queue whose own wait is 0;
    21 is refused before any message is taken, so the waiting message stays unreceived.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-waitbound-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0", "VisibilityTimeout": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    sqs.send_message(QueueUrl=url, MessageBody="waiting-message")

    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=21))
    assert got == (
        "InvalidParameterValue",
        "Value 21 for parameter WaitTimeSeconds is invalid. Reason: Must be >= 0 and <= 20, if provided.",
    ), f"WaitTimeSeconds=21 gave {got!r}"

    # At the limit the same call is accepted, and the refused call took nothing: first receive.
    held = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    assert [m["Body"] for m in held] == ["waiting-message"], f"WaitTimeSeconds=20 returned {held!r}"
    assert held[0]["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"receive count after the refused call was {held[0]['Attributes']!r}, expected 1"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=held[0]["ReceiptHandle"])

    # On the now-empty queue a 20 s poll stays open and returns a message sent while it waits.
    result: dict = {}

    def poll():
        try:
            result["msgs"] = sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20
            ).get("Messages", [])
        except Exception as exc:  # any failure is surfaced by the assertion after join
            result["error"] = repr(exc)

    poller = threading.Thread(target=poll)
    poller.start()
    # fixed-wait: lets the poll reach the queue before the message it must catch is sent
    time.sleep(3)
    sqs.send_message(QueueUrl=url, MessageBody="arrived-mid-poll")
    poller.join(timeout=60)
    assert not poller.is_alive(), "the 20 s ReceiveMessage did not return within 60 s"
    assert "error" not in result, f"the 20 s ReceiveMessage raised {result['error']}"
    assert "msgs" in result, f"the 20 s ReceiveMessage returned no response: {result!r}"
    bodies = [m["Body"] for m in result["msgs"]]
    assert bodies == ["arrived-mid-poll"], f"the open 20 s poll returned {bodies!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=result["msgs"][0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
