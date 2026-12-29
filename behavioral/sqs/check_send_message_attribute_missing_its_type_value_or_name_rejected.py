"""send-message-attribute-missing-its-type-value-or-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-attribute-missing-its-type-value-or-name-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the send was accepted, expected a refusal: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """SendMessage refuses a user attribute with no or an empty type, no or an empty value, or an
    empty name, each with its own message, and enqueues none of them; a complete attribute
    beside them is delivered with its name, type and value.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    # The SDK requires DataType locally; turning that off lets the request reach SQS.
    sqs = ctx.client("sqs", config=Config(parameter_validation=False))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-attrparts-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))

    name = "colour"
    no_type = f"Message (user) attribute '{name}' must contain a non-empty attribute type."
    no_string = f"Message (user) attribute '{name}' must contain a non-empty value of type 'String'."
    no_number = f"Message (user) attribute '{name}' must contain a non-empty value of type 'Number'."
    no_name = "The request must contain non-empty message (user) attribute names."
    def send(label: str, attrs: dict) -> tuple[str, str]:
        return _refusal(lambda: sqs.send_message(
            QueueUrl=url, MessageBody=f"refused-{label}", MessageAttributes=attrs))

    for label, attrs in (("type-absent", {name: {"StringValue": "blue"}}),
                         ("type-empty", {name: {"DataType": "", "StringValue": "blue"}})):
        got = send(label, attrs)
        assert got == ("InvalidParameterValue", no_type), f"{label}: got {got!r}, expected {no_type!r}"
    for label, attrs in (("string-value-absent", {name: {"DataType": "String"}}),
                         ("string-value-empty", {name: {"DataType": "String", "StringValue": ""}})):
        got = send(label, attrs)
        assert got == ("InvalidParameterValue", no_string), (
            f"{label}: got {got!r}, expected {no_string!r}"
        )
    got = send("number-value-absent", {name: {"DataType": "Number"}})
    assert got == ("InvalidParameterValue", no_number), f"Number without a value gave {got!r}"
    got = send("name-empty", {"": {"DataType": "String", "StringValue": "blue"}})
    assert got == ("InvalidParameterValue", no_name), f"an empty attribute name gave {got!r}"

    complete = {"DataType": "String", "StringValue": "blue"}
    sent = sqs.send_message(QueueUrl=url, MessageBody="accepted", MessageAttributes={name: complete})
    assert re.fullmatch(_UUID, sent.get("MessageId") or ""), (
        f"the complete attribute's send returned MessageId {sent.get('MessageId')!r}, not a UUID"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 20.0)))
    bodies: set[str] = set()
    delivered = None
    empty_polls = 0
    # Drain until two long polls in a row come back empty, so a refused body enqueued behind
    # the accepted one is still seen; each received message stays hidden for the check's length.
    while delivered is None or empty_polls < 2:
        page = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            VisibilityTimeout=120, MessageAttributeNames=["All"],
        ).get("Messages", [])
        empty_polls = 0 if page else empty_polls + 1
        for m in page:
            bodies.add(m["Body"])
            if m["Body"] == "accepted" and delivered is None:
                delivered = m
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the queue was not drained before the deadline; accepted arrived: "
                f"{delivered is not None}, received bodies {sorted(bodies)!r}"
            )

    refused_seen = sorted(b for b in bodies if b.startswith("refused-"))
    assert refused_seen == [], f"refused sends were enqueued: {refused_seen!r}"
    back = delivered.get("MessageAttributes", {})
    shape = {k: (v.get("DataType"), v.get("StringValue")) for k, v in back.items()}
    assert shape == {name: ("String", "blue")}, (
        f"the delivered attributes were {shape!r}, expected {{{name!r}: ('String', 'blue')}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
