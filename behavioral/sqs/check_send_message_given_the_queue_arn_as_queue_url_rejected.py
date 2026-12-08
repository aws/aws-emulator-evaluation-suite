"""send-message-given-the-queue-arn-as-queue-url-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-given-the-queue-arn-as-queue-url-rejected"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING_CODE = "AWS.SimpleQueueService.NonExistentQueue"
_BAD_ADDRESS = "InvalidAddress"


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
        if exc.response["Error"]["Code"] != _MISSING_CODE:
            raise


def _drain(sqs, url, budget_s=40.0) -> list:
    """Every body the queue hands out until two empty long polls in a row, deleting each."""
    bodies, empties = [], 0
    deadline = time.monotonic() + budget_s
    while empties < 2 and time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", [])
        empties = 0 if batch else empties + 1
        for msg in batch:
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SendMessage addresses a queue by its URL: the queue's own ARN given as QueueUrl is refused
    as an address invalid for the endpoint and enqueues nothing; the same send to the URL arrives.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-arnaddr-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}", (
        f"QueueArn has an unexpected form: {arn!r}"
    )

    sqs.send_message(QueueUrl=url, MessageBody="through-the-url")
    got = _refusal(lambda: sqs.send_message(QueueUrl=arn, MessageBody="through-the-arn"))
    want = (_BAD_ADDRESS, f"The address {arn} is not valid for this endpoint.")
    assert got == want, f"SendMessage with the queue ARN as QueueUrl: expected {want!r}, got {got!r}"

    bodies = _drain(sqs, url)
    assert bodies == ["through-the-url"], (
        f"only the send to the URL may be enqueued; the queue handed out {bodies!r}"
    )

    sqs.send_message(QueueUrl=url, MessageBody="through-the-arn")
    again = _drain(sqs, url)
    assert again == ["through-the-arn"], (
        f"the refused body sent to the URL should be delivered once; got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
