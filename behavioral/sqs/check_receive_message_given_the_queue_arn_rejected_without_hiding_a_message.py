"""receive-message-given-the-queue-arn-rejected-without-hiding-a-message."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-message-given-the-queue-arn-rejected-without-hiding-a-message"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_queue(sqs, url):
    """Delete the queue, treating an already-missing queue as gone."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


def _visible_depth(sqs, url, want, budget_s=60.0) -> str:
    """ApproximateNumberOfMessages polled until it reads ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        depth = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"]
        )["Attributes"]["ApproximateNumberOfMessages"]
        if depth == want:
            return depth
        if time.monotonic() > deadline:
            raise AssertionError(f"visible depth never read {want!r} in {budget_s}s: {depth!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ReceiveMessage given the queue's ARN as QueueUrl is refused as an invalid address and hides
    nothing: a long visibility timeout on it leaves the message for the URL's first receive.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-rcvarn-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    sent = sqs.send_message(QueueUrl=url, MessageBody="waiting-for-a-reader")["MessageId"]
    _visible_depth(sqs, url, "1")

    got = _refusal(lambda: sqs.receive_message(
        QueueUrl=arn, MaxNumberOfMessages=1, VisibilityTimeout=600, WaitTimeSeconds=0
    ))
    want = ("InvalidAddress", f"The address {arn} is not valid for this endpoint.")
    assert got == want, f"ReceiveMessage with the queue ARN: expected {want!r}, got {got!r}"

    # Had the refused receive taken the message, it would stay hidden for 600 s.
    _visible_depth(sqs, url, "1")
    batch = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5, VisibilityTimeout=30,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    assert [m["MessageId"] for m in batch] == [sent], (
        f"the URL's receive should hand out message {sent!r}; got {batch!r}"
    )
    count = batch[0]["Attributes"]["ApproximateReceiveCount"]
    assert count == "1", f"the refused receive must not count as a delivery: receive count {count!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=batch[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
