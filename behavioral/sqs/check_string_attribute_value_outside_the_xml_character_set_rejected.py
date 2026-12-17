"""string-attribute-value-outside-the-xml-character-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-attribute-value-outside-the-xml-character-set-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PERMITTED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"
# Each refused code point beside the label SQS prints for it.
_OUTSIDE = (("\x00", "#x0"), ("\x08", "#x8"), ("\x1f", "#x1F"), ("\ufffe", "#xFFFE"))
# The legal neighbours of those code points, carried in one String value.
_EDGES = "edge:\t\n\r \ud7ff\ue000\ufffd\U00010000\U0010ffff"
_RAW = b"\x00\x08\x1f\xff\xfe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The Error dict ``fn`` raises; a call that is accepted raises naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the send was expected to be refused, but it was accepted: {result!r}")


def _drain(sqs, url: str, want: int) -> list[dict]:
    """Receive and delete until ``want`` messages arrived and one more poll comes back empty."""
    got: list[dict] = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if not batch and len(got) >= want:
            return got
        for m in batch:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    raise AssertionError(f"the queue did not settle in 40 s; received {len(got)} of {want}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A String message attribute value holding a code point outside the XML character set is
    refused with InvalidParameterValue naming the attribute and the character, and nothing is
    enqueued; the set's edge characters in a String, and the same bytes as Binary, are delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-attrchars-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sqs.send_message(
        QueueUrl=url, MessageBody="legal-neighbours",
        MessageAttributes={
            "label": {"DataType": "String", "StringValue": _EDGES},
            "blob": {"DataType": "Binary", "BinaryValue": _RAW},
        },
    )

    for ch, shown in _OUTSIDE:
        err = _refusal(lambda ch=ch: sqs.send_message(
            QueueUrl=url, MessageBody=f"refused-{shown}",
            MessageAttributes={"label": {"DataType": "String", "StringValue": f"a{ch}b"}},
        ))
        want = (
            f"Message (user) attribute 'label' value contains invalid binary character "
            f"'{shown}'. You must use only the following supported characters: {_PERMITTED}."
        )
        got = (err.get("Code"), err.get("Message"))
        assert got == ("InvalidParameterValue", want), (
            f"a String value holding {shown}: expected {('InvalidParameterValue', want)!r}, "
            f"got {got!r}"
        )

    delivered = _drain(sqs, url, 1)
    bodies = [m["Body"] for m in delivered]
    assert bodies == ["legal-neighbours"], (
        f"only the legal-neighbour message belongs in the queue; received bodies {bodies!r}"
    )
    attrs = delivered[0].get("MessageAttributes", {})
    assert attrs.get("label", {}).get("StringValue") == _EDGES, (
        f"the edge characters did not round-trip exactly: {attrs.get('label')!r}"
    )
    assert attrs.get("blob", {}).get("BinaryValue") == _RAW, (
        f"the Binary value with the same code points did not round-trip: {attrs.get('blob')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
