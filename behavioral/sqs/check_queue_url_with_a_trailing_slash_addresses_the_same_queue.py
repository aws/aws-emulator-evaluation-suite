"""queue-url-with-a-trailing-slash-addresses-the-same-queue."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-url-with-a-trailing-slash-addresses-the-same-queue"
GROUP = "queue-addressing"
SERVICES = ["sqs"]


def _attribute_until(sqs, address: str, attr: str, want: str, budget_s: float = 60.0) -> str:
    """One queue attribute read at ``address`` until it equals ``want``; raises with the last."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.get_queue_attributes(QueueUrl=address, AttributeNames=[attr])["Attributes"][attr]
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{attr} at {address!r} was {got!r} after {budget_s}s, want {want!r}")
        time.sleep(2)


def _drained_until(sqs, address: str, budget_s: float = 60.0) -> dict:
    """Both depth counters at ``address`` read together until each is "0"; raises with the last."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.get_queue_attributes(QueueUrl=address, AttributeNames=names)["Attributes"]
        if all(got[n] == "0" for n in names):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue's depth was {got!r} after {budget_s}s, want both 0")
        time.sleep(2)


def _first_message(sqs, address: str, budget_s: float = 40.0) -> dict:
    """The first message received at ``address``; raises if none arrives in the bounded wait."""
    deadline = time.monotonic() + budget_s
    while True:
        msgs = sqs.receive_message(QueueUrl=address, MaxNumberOfMessages=1, WaitTimeSeconds=2)
        if msgs.get("Messages"):
            return msgs["Messages"][0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message arrived at {address!r} within {budget_s}s")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A queue URL with a trailing slash names the same queue: an attribute set through it is read
    back through the plain URL, a message sent through it is received through the plain URL, and
    deleting that message through it empties the queue before its visibility timeout could lapse.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-slashurl-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "trailing-slash-url"})["QueueUrl"]

    def _drop_queue(address=url) -> None:
        try:
            sqs.delete_queue(QueueUrl=address)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    ctx.on_cleanup(_drop_queue)
    slashed = url + "/"

    sqs.set_queue_attributes(QueueUrl=slashed, Attributes={"VisibilityTimeout": "600"})
    _attribute_until(sqs, url, "VisibilityTimeout", "600")

    own_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    via_slash = sqs.get_queue_attributes(QueueUrl=slashed, AttributeNames=["QueueArn"])["Attributes"]
    assert via_slash == own_arn, f"the slashed URL read {via_slash!r}, the URL reads {own_arn!r}"

    sent = sqs.send_message(QueueUrl=slashed, MessageBody="pallet 9 through the slashed URL")
    msg = _first_message(sqs, url)
    assert (msg["MessageId"], msg["Body"]) == (sent["MessageId"], "pallet 9 through the slashed URL"), (
        f"the plain URL received {msg['MessageId']!r} {msg['Body']!r}, sent {sent['MessageId']!r}"
    )
    sqs.delete_message(QueueUrl=slashed, ReceiptHandle=msg["ReceiptHandle"])
    # The 600 s visibility timeout outlasts the poll, so an ignored delete keeps a message in flight.
    _drained_until(sqs, url)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
