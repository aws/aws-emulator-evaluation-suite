"""message-attribute-type-without-a-dot-before-its-label-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-attribute-type-without-a-dot-before-its-label-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_KEY = "Shape"
# A base type run straight into a label, and the same label behind the dot the custom form needs.
# "String..x" keeps a label that itself begins with a dot.
_PAIRS = [
    ("Stringify", "String.ify", "StringValue", "text"),
    ("String-json", "String.-json", "StringValue", "{}"),
    ("Numbers", "Number.s", "StringValue", "3.5"),
    ("BinaryData", "Binary.Data", "BinaryValue", b"\x10\x20"),
    ("Stringx", "String..x", "StringValue", "dotted"),
]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; a call that goes through raises with what it returned."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the send was expected to be refused but succeeded: {reply!r}")


def _until_usable(sqs, url: str) -> None:
    """A new queue may answer as nonexistent for a moment; read it until it is served (bounded)."""
    for attempt in range(8):
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom attribute type needs a dot between the base type and its label: 'Stringify' or
    'Numbers' is refused, while 'String.ify', 'Number.s' and 'String..x' are stored verbatim.
    Every refused send precedes the last accepted one in one FIFO message group, bounding its absence.
    """
    sqs = ctx.client("sqs")
    qname = ctx.unique_name("sim2real-behav-dtdot-")[:70] + ".fifo"
    url = sqs.create_queue(
        QueueName=qname, Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{qname}"), f"unexpected queue URL form {url!r}"
    _until_usable(sqs, url)

    expected_refusal = (
        "InvalidParameterValue",
        f"The type of message (user) attribute '{_KEY}' is invalid. You must use only the "
        f"following supported type prefixes: Binary, Number, String.",
    )
    stored: dict[str, dict] = {}
    for joined, dotted, field, value in _PAIRS:
        got = _refused(lambda t=joined, f=field, v=value: sqs.send_message(
            QueueUrl=url, MessageBody=f"no-dot {t}", MessageGroupId="g", MessageAttributes={_KEY: {"DataType": t, f: v}}
        ))
        assert got == expected_refusal, f"DataType {joined!r}: wanted {expected_refusal!r}, got {got!r}"
        reply = sqs.send_message(
            QueueUrl=url, MessageBody=f"dot {dotted}", MessageGroupId="g", MessageAttributes={_KEY: {"DataType": dotted, field: value}}
        )
        assert len(reply["MD5OfMessageAttributes"]) == 32, f"{dotted}: no attribute digest in {reply!r}"
        stored[f"dot {dotted}"] = {"DataType": dotted, field: value}

    left = ctx.time_left()
    poll_cap = max(5.0, min(60.0, (600.0 if left is None else left) - 20.0))
    deadline = time.monotonic() + poll_cap
    arrived: dict[str, dict] = {}
    while not set(stored) <= set(arrived):
        assert time.monotonic() < deadline, (
            f"accepted messages {sorted(set(stored) - set(arrived))!r} not received in {poll_cap:.0f}s"
        )
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120,
            MessageAttributeNames=[_KEY],
        ).get("Messages", [])
        for msg in batch:
            arrived[msg["Body"]] = msg.get("MessageAttributes", {}).get(_KEY, {})
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])

    # One group delivers in send order: a refused send that was stored would precede the last one.
    leaked = sorted(b for b in arrived if b.startswith("no-dot "))
    assert leaked == [], f"refused sends were delivered: {leaked!r}"
    for body, sent in stored.items():
        echoed = {k: v for k, v in arrived[body].items() if k in sent}
        assert echoed == sent, f"{body!r}: read back {arrived[body]!r}, sent {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
