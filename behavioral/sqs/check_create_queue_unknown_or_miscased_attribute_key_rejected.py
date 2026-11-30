"""create-queue-unknown-or-miscased-attribute-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-unknown-or-miscased-attribute-key-rejected"
GROUP = "validation"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (_GONE, "QueueDoesNotExist"):
            raise


def _receive_body(sqs, url: str, deadline_s: float = 30.0) -> list:
    """Bodies received from ``url``, polling until one arrives or the deadline passes."""
    end = time.monotonic() + deadline_s
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if bodies or time.monotonic() > end:
            return bodies


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateQueue refuses an attribute key outside the documented set, and a legal key spelled in
    the wrong case, creating no queue; the same create with only the legal key makes a usable queue.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cqkey-")
    labels = {"sim2real": CHECK}

    unknown = _refusal(lambda: sqs.create_queue(
        QueueName=name, tags=labels,
        Attributes={"VisibilityTimeout": "45", "MessageColour": "teal"}))
    assert unknown == ("InvalidAttributeName", "Unknown Attribute MessageColour."), (
        f"CreateQueue with the key MessageColour answered {unknown!r}")

    miscased = _refusal(lambda: sqs.create_queue(
        QueueName=name, tags=labels, Attributes={"visibilitytimeout": "45"}))
    assert miscased == ("InvalidAttributeName", "Unknown Attribute visibilitytimeout."), (
        f"CreateQueue with the lower-cased key visibilitytimeout answered {miscased!r}")

    absent = _refusal(lambda: sqs.get_queue_url(QueueName=name))
    assert absent == (_GONE, "The specified queue does not exist."), (
        f"after two refused creates GetQueueUrl answered {absent!r}, expected {_GONE}")

    url = sqs.create_queue(
        QueueName=name, tags=labels, Attributes={"VisibilityTimeout": "45"})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert attrs.get("VisibilityTimeout") == "45", (
        f"the accepted create stored VisibilityTimeout {attrs.get('VisibilityTimeout')!r}, "
        f"expected '45'")

    body = f"probe {name}"
    sqs.send_message(QueueUrl=url, MessageBody=body)
    bodies = _receive_body(sqs, url)
    assert bodies == [body], f"the queue made by the legal create returned {bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
