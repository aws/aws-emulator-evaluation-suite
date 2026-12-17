"""attribute-name-refused-on-send-is-accepted-as-a-receive-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-name-refused-on-send-is-accepted-as-a-receive-filter"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_BAD_NAME = "trace..id"
_GOOD_NAME = "trace.id"
_SEND_CODE = "InvalidParameterValue"
_SEND_MSG = "Message (user) attribute name must not have successive '.' characters."


def _refusal(fn) -> dict:
    """The Error dict of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _receive_one(sqs, url: str, names: list[str], visibility: int) -> dict:
    """Poll until one message arrives under the attribute filter ``names``; raise on the deadline."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2,
                                   VisibilityTimeout=visibility,
                                   MessageAttributeNames=names).get("Messages", [])
        if msgs:
            return msgs[0]
    raise AssertionError(f"no message arrived within 30 s under the filter {names!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An attribute name with consecutive periods is refused on SendMessage, yet as a ReceiveMessage
    filter it is accepted and selects nothing; the legal neighbour selects the stored attribute.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-rcvfilter-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))

    err = _refusal(lambda: sqs.send_message(QueueUrl=url, MessageBody="refused", MessageAttributes={
        _BAD_NAME: {"DataType": "String", "StringValue": "abc"}}))
    assert (err.get("Code"), err.get("Message")) == (_SEND_CODE, _SEND_MSG), (
        f"SendMessage with an attribute named {_BAD_NAME!r} gave {err!r}"
    )

    sent = sqs.send_message(QueueUrl=url, MessageBody="kept", MessageAttributes={
        _GOOD_NAME: {"DataType": "String", "StringValue": "abc"}})

    # Visibility 0 leaves the message receivable for the second filter at once.
    unmatched = _receive_one(sqs, url, [_BAD_NAME], 0)
    assert unmatched["MessageId"] == sent["MessageId"], (
        "the malformed filter returned a message other than the one accepted, so the refused send "
        "was enqueued"
    )
    assert "MessageAttributes" not in unmatched and "MD5OfMessageAttributes" not in unmatched, (
        f"the filter {_BAD_NAME!r} selected attributes: "
        f"{sorted(k for k in unmatched if k.startswith(('MessageAttr', 'MD5OfMessageAttr')))!r}"
    )

    matched = _receive_one(sqs, url, [_GOOD_NAME], 30)
    assert matched["MessageId"] == sent["MessageId"], "the legal filter returned another message"
    attrs = matched.get("MessageAttributes", {})
    assert attrs == {_GOOD_NAME: {"DataType": "String", "StringValue": "abc"}}, (
        f"the filter {_GOOD_NAME!r} selected {attrs!r}"
    )
    assert matched.get("MD5OfMessageAttributes") == sent["MD5OfMessageAttributes"], (
        f"the selected attribute's digest {matched.get('MD5OfMessageAttributes')!r} differs from "
        f"the one SendMessage returned {sent['MD5OfMessageAttributes']!r}"
    )

    sqs.delete_message(QueueUrl=url, ReceiptHandle=matched["ReceiptHandle"])
    rest = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                               MessageAttributeNames=["All"]).get("Messages", [])
    assert [m["Body"] for m in rest] == [], (
        f"after deleting the one accepted message the queue still held {[m['Body'] for m in rest]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
