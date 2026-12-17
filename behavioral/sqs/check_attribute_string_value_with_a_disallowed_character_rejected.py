"""attribute-string-value-with-a-disallowed-character-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-string-value-with-a-disallowed-character-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

# U+0008 lies outside the XML 1.0 character set; tab and U+FFFD are its legal neighbours.
_BAD = "line\u0008feed"
_GOOD_TAB = "col1\tcol2"
_GOOD_EDGE = "edge�end"
_WANT_CODE = "InvalidParameterValue"
_WANT_MSG = (
    "Message (user) attribute 'note' value contains invalid binary character '#x8'. You must use "
    "only the following supported characters: #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] "
    "| [#x10000-#x10FFFF]."
)


def _refusal(fn) -> dict:
    """The Error dict of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _attr(value: str) -> dict:
    return {"note": {"DataType": "String", "StringValue": value}}


def _drain(sqs, url: str, want: int) -> list[dict]:
    """Receive and delete until ``want`` messages arrived and one more receive comes back empty."""
    got: list[dict] = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if not msgs and len(got) >= want:
            return got
        for m in msgs:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    raise AssertionError(f"drained {len(got)} message(s) of {want} before the deadline")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A String message attribute whose value holds a character outside the allowed set is refused
    on SendMessage and fails only its own SendMessageBatch entry; nothing of it is enqueued, while
    tab and U+FFFD values, and the same bytes as a Binary value, are delivered byte-exact.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_MessageAttributeValue.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-messages.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-attrchar-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))

    ok = sqs.send_message(QueueUrl=url, MessageBody="single-good",
                          MessageAttributes=_attr(_GOOD_TAB))
    assert ok.get("MessageId"), f"positive control: the tab-valued attribute send gave {ok!r}"

    err = _refusal(lambda: sqs.send_message(QueueUrl=url, MessageBody="single-bad",
                                            MessageAttributes=_attr(_BAD)))
    assert (err.get("Code"), err.get("Message")) == (_WANT_CODE, _WANT_MSG), (
        f"SendMessage with U+0008 in an attribute value gave {err!r}"
    )

    batch = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "good", "MessageBody": "batch-good", "MessageAttributes": _attr(_GOOD_EDGE)},
        {"Id": "bad", "MessageBody": "batch-bad", "MessageAttributes": _attr(_BAD)},
    ])
    succeeded = [e["Id"] for e in batch.get("Successful", [])]
    failed = {e["Id"]: e for e in batch.get("Failed", [])}
    assert succeeded == ["good"], f"batch Successful ids were {succeeded!r}, expected ['good']"
    assert list(failed) == ["bad"], f"batch Failed ids were {list(failed)!r}, expected ['bad']"
    entry = failed["bad"]
    assert (entry.get("Code"), entry.get("Message"), entry.get("SenderFault")) == (
        _WANT_CODE, _WANT_MSG, True), f"the refused batch entry read {entry!r}"

    # The same byte is legal in a Binary attribute, which carries no character set.
    raw = _BAD.encode("utf-8")
    sqs.send_message(QueueUrl=url, MessageBody="binary-good",
                     MessageAttributes={"note": {"DataType": "Binary", "BinaryValue": raw}})

    got = _drain(sqs, url, 3)
    delivered = sorted(
        (m["Body"], m.get("MessageAttributes", {}).get("note", {}).get("StringValue"),
         m.get("MessageAttributes", {}).get("note", {}).get("BinaryValue"))
        for m in got
    )
    assert delivered == [("batch-good", _GOOD_EDGE, None), ("binary-good", None, raw),
                         ("single-good", _GOOD_TAB, None)], (
        f"the queue must hold exactly the three accepted messages with their values byte-exact; "
        f"received {delivered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
