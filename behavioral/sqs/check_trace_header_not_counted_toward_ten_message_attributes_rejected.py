"""trace-header-not-counted-toward-ten-message-attributes-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-header-not-counted-toward-ten-message-attributes-rejected"
GROUP = "limits"
SERVICES = ["sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _custom(count: int, tag: str) -> dict:
    """``count`` String message attributes whose values carry ``tag``."""
    return {f"k{n}": {"DataType": "String", "StringValue": f"{tag}/{n}"} for n in range(count)}


def _trace_header(seed: str) -> str:
    """A well-formed X-Ray trace header whose root epoch is the live clock."""
    digest = hashlib.sha256(seed.encode()).hexdigest()
    return f"Root=1-{int(time.time()):08x}-{digest[:24]};Parent={digest[24:40]};Sampled=1"


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the send was expected to be refused, but it returned {result!r}")


def _drain(sqs, url: str) -> dict:
    """Body -> received message, read until a receive after the first arrival comes back empty."""
    seen: dict = {}
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"], MessageSystemAttributeNames=["AWSTraceHeader"],
        ).get("Messages", [])
        if not batch and seen:
            return seen
        for msg in batch:
            seen[msg["Body"]] = msg
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    raise AssertionError(f"the queue did not settle within 30 s; received bodies {sorted(seen)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The AWSTraceHeader system attribute sits outside the 10-attribute cap: 10 custom attributes
    plus the header are delivered with both, while 11 plus the header are refused as 11 attributes.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-trace-cap-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    header = _trace_header(name)
    system = {"AWSTraceHeader": {"DataType": "String", "StringValue": header}}

    at_cap = _custom(10, "at-cap")
    sqs.send_message(
        QueueUrl=url, MessageBody="ten-plus-trace", MessageAttributes=at_cap,
        MessageSystemAttributes=system,
    )

    over = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="eleven-plus-trace", MessageAttributes=_custom(11, "over"),
        MessageSystemAttributes=system,
    ))
    expected = ("InvalidParameterValue",
                "Number of message attributes [11] exceeds the allowed maximum [10].")
    assert over == expected, f"11 custom attributes plus the trace header were refused with {over!r}"

    received = _drain(sqs, url)
    assert sorted(received) == ["ten-plus-trace"], (
        f"the queue must hold only the accepted message; received bodies {sorted(received)!r}"
    )
    msg = received["ten-plus-trace"]
    values = {k: v.get("StringValue") for k, v in msg.get("MessageAttributes", {}).items()}
    assert values == {k: v["StringValue"] for k, v in at_cap.items()}, (
        f"the 10 custom attributes came back as {values!r}"
    )
    assert msg.get("Attributes", {}).get("AWSTraceHeader") == header, (
        f"the trace header came back as {msg.get('Attributes', {}).get('AWSTraceHeader')!r}, "
        f"expected {header!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
