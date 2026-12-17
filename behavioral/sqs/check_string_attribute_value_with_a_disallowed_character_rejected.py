"""string-attribute-value-with-a-disallowed-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-attribute-value-with-a-disallowed-character-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_ATTR = "note"
_ALLOWED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"
# Code points outside the XML character set the message-content rule admits.
_DISALLOWED = {"\x01": "#x1", "\ufffe": "#xFFFE"}
# Legal neighbours at the edges of that set, each in its own String attribute.
_LEGAL = {
    "whitespace": "a\tb\nc\rd",
    "bmp-edges": " \ud7ff\ue000\ufffd",
    "astral": "\U00010000\U0010ffff",
}


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the send was expected to be refused but was accepted: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str) -> list:
    """Every message the queue hands out until two long polls in a row come back empty."""
    seen: list = []
    empty = 0
    for _ in range(12):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if not got:
            empty += 1
            if empty == 2 and seen:
                return seen
            continue
        empty = 0
        for msg in got:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A String message attribute value carrying a code point outside the allowed XML set is
    refused, and nothing is enqueued; edge characters inside the set round-trip byte-exact with
    a matching attribute digest.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-attrval-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    for char, label in _DISALLOWED.items():
        got = _refusal(lambda c=char, lb=label: sqs.send_message(
            QueueUrl=url, MessageBody=f"refused-{lb}",
            MessageAttributes={_ATTR: {"DataType": "String", "StringValue": f"x{c}y"}},
        ))
        want = (
            "InvalidParameterValue",
            f"Message (user) attribute '{_ATTR}' value contains invalid binary character "
            f"'{label}'. You must use only the following supported characters: {_ALLOWED}.",
        )
        assert got == want, f"a String attribute value holding {label} gave {got!r}, expected {want!r}"

    attrs = {k: {"DataType": "String", "StringValue": v} for k, v in _LEGAL.items()}
    sent = sqs.send_message(QueueUrl=url, MessageBody="accepted-edges", MessageAttributes=attrs)

    received = _drain(sqs, url)
    bodies = sorted(m["Body"] for m in received)
    assert bodies == ["accepted-edges"], (
        f"the queue handed out bodies {bodies!r}; only the legal-edge message was accepted"
    )
    msg = received[0]
    values = {k: (v["DataType"], v["StringValue"]) for k, v in msg["MessageAttributes"].items()}
    want_values = {k: ("String", v) for k, v in _LEGAL.items()}
    assert values == want_values, f"attributes read back as {values!r}, expected {want_values!r}"
    assert msg["MD5OfMessageAttributes"] == sent["MD5OfMessageAttributes"], (
        f"receive digest {msg['MD5OfMessageAttributes']!r} differs from the send digest "
        f"{sent['MD5OfMessageAttributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
