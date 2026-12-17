"""custom-attribute-type-label-with-a-disallowed-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-attribute-type-label-with-a-disallowed-character-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_ATTR = "kind"
_ALLOWED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"
# The legal neighbour: a custom label of spaces, punctuation and non-ASCII letters.
_LEGAL_TYPE = "String.v1 \u00e9t\u00e9/x"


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


def _take_all(sqs, url: str) -> list:
    """Messages handed out (and deleted) until two long polls in a row are empty after the first."""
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
    """SendMessage refuses a custom attribute DataType whose label holds a control character and
    enqueues nothing; a label of spaces, punctuation and non-ASCII letters is accepted and the
    DataType reads back unchanged.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-typelabel-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    got = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="refused-label",
        MessageAttributes={_ATTR: {"DataType": "String.a\x01b", "StringValue": "v"}},
    ))
    want = (
        "InvalidParameterValue",
        f"Message (user) attribute '{_ATTR}' type contains invalid binary character '#x1'. "
        f"You must use only the following sets of supported characters: {_ALLOWED}.",
    )
    assert got == want, f"a DataType label holding #x1 gave {got!r}, expected {want!r}"

    sent = sqs.send_message(
        QueueUrl=url, MessageBody="accepted-label",
        MessageAttributes={_ATTR: {"DataType": _LEGAL_TYPE, "StringValue": "v"}},
    )

    received = _take_all(sqs, url)
    bodies = sorted(m["Body"] for m in received)
    assert bodies == ["accepted-label"], (
        f"the queue handed out bodies {bodies!r}; only the legal-label message was accepted"
    )
    attr = received[0]["MessageAttributes"][_ATTR]
    assert (attr["DataType"], attr["StringValue"]) == (_LEGAL_TYPE, "v"), (
        f"the custom-typed attribute read back as {attr!r}"
    )
    assert received[0]["MD5OfMessageAttributes"] == sent["MD5OfMessageAttributes"], (
        f"receive digest {received[0]['MD5OfMessageAttributes']!r} differs from the send digest "
        f"{sent['MD5OfMessageAttributes']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
