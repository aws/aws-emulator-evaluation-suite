"""fifo-send-refused-for-an-untyped-attribute-leaves-its-deduplication-id-unused."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-refused-for-an-untyped-attribute-leaves-its-deduplication-id-unused"
GROUP = "fifo"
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A FIFO send SQS refuses for an attribute with no type does not register its deduplication
    id: the corrected send with that id is enqueued and delivered, and only a repeat of the
    accepted send is deduplicated to its MessageId.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/using-messagededuplicationid-property.html
    """
    # The SDK requires DataType locally; turning that off lets the request reach SQS.
    sqs = ctx.client("sqs", config=Config(parameter_validation=False))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifoattr-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))

    dedup = ctx.unique_name("dedup-")
    common = {"QueueUrl": url, "MessageGroupId": "g1", "MessageDeduplicationId": dedup}
    got = _refusal(lambda: sqs.send_message(
        MessageBody="untyped", MessageAttributes={"step": {"StringValue": "one"}}, **common))
    want = ("InvalidParameterValue",
            "Message (user) attribute 'step' must contain a non-empty attribute type.")
    assert got == want, f"the untyped send gave {got!r}, expected {want!r}"

    typed = {"step": {"DataType": "String", "StringValue": "one"}}
    accepted = sqs.send_message(MessageBody="typed", MessageAttributes=typed, **common)
    assert re.fullmatch(_UUID, accepted.get("MessageId") or ""), (
        f"the corrected send's MessageId {accepted.get('MessageId')!r} is not a UUID"
    )
    assert re.fullmatch(r"[0-9]+", accepted.get("SequenceNumber") or ""), (
        f"the corrected send's SequenceNumber {accepted.get('SequenceNumber')!r} is not all digits"
    )
    repeat = sqs.send_message(MessageBody="typed", MessageAttributes=typed, **common)
    assert repeat.get("MessageId") == accepted["MessageId"], (
        f"a repeat of the accepted send got MessageId {repeat.get('MessageId')!r}, expected the "
        f"accepted send's {accepted['MessageId']!r}; the id was not deduplicated"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 20.0)))
    delivered: list[dict] = []
    while not delivered:
        if time.monotonic() > deadline:
            raise AssertionError("the corrected send was never delivered")
        delivered = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
    summary = [(m["Body"], m["MessageId"] == accepted["MessageId"]) for m in delivered]
    assert summary == [("typed", True)], (
        f"delivered (body, is-accepted-id) pairs were {summary!r}, expected [('typed', True)]"
    )
    attr = delivered[0].get("MessageAttributes", {}).get("step", {})
    assert (attr.get("DataType"), attr.get("StringValue")) == ("String", "one"), (
        f"the delivered attribute was {attr!r}, expected String 'one'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
