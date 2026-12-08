"""number-attribute-outside-its-magnitude-range-rejected."""
from __future__ import annotations

import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "number-attribute-outside-its-magnitude-range-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

# Each refused magnitude sits one step past a legal neighbour that is sent alongside it.
_INSIDE = ("9.9E125", "-9.9E125", "1E-128", "-1E-128")
_OUTSIDE = ("1E126", "-1E126", "1E-129", "-1E-129")
_ATTR = "amount"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected SendMessage to be refused, but it was accepted: {result!r}")


def _drain(sqs, url: str, want: int) -> dict:
    """Body -> stored Number value for every message received, deleting each as it is read."""
    seen: dict = {}
    for _ in range(15):
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   MessageAttributeNames=["All"])
        batch = resp.get("Messages", [])
        for msg in batch:
            seen[msg["Body"]] = msg["MessageAttributes"][_ATTR]["StringValue"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(seen) >= want and not batch:
            return seen
        time.sleep(1)
    raise AssertionError(f"received {sorted(seen)!r} before the drain budget ran out")


def _plain(value: str) -> str:
    """The value written out in positional notation, as a stored Number reads back."""
    return format(Decimal(value), "f")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Number attribute's magnitude must lie in [10^-128, 10^126): 10^126 and 10^-129 of either
    sign are refused with their exact message and enqueue nothing, while the nearest legal values
    are accepted and read back in positional notation.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-numrange-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    def send(value: str):
        return sqs.send_message(
            QueueUrl=url, MessageBody=f"value {value}",
            MessageAttributes={_ATTR: {"DataType": "Number", "StringValue": value}})

    for value in _INSIDE:
        sent = send(value)
        assert sent.get("MessageId"), f"legal Number {value!r} was not accepted: {sent!r}"

    for value in _OUTSIDE:
        got = _refusal(lambda v=value: send(v))
        want = ("InvalidParameterValue",
                f"Message (user) attribute '{_ATTR}' number value [{value}] must be between "
                "10^-128 and 10^126.")
        assert got == want, f"Number {value!r} answered {got!r}, expected {want!r}"

    stored = _drain(sqs, url, len(_INSIDE))
    expected = {f"value {v}": _plain(v) for v in _INSIDE}
    assert stored == expected, (
        f"the queue held {sorted(stored)!r} with values {stored!r}; expected exactly the legal "
        f"values {expected!r} and none of the refused ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
