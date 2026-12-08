"""trace-header-typed-other-than-string-is-digested-but-not-delivered."""
from __future__ import annotations

import hashlib
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-header-typed-other-than-string-is-digested-but-not-delivered"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_HEADER = "Root=1-6761f0a3-5e4d3c2b1a0f9e8d7c6b5a49;Parent=7c6b5a4938271605;Sampled=1"
_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"

# body -> (DataType, value, is_binary); only the String-typed header is a trace header on receipt.
_SENDS = {
    "declared String": ("String", _HEADER, False),
    "declared Binary": ("Binary", _HEADER, True),
    "declared Number": ("Number", "1024", False),
    "declared String.trace": ("String.trace", _HEADER, False),
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An AWSTraceHeader typed Binary, Number or String.<label> is accepted and digested like any
    attribute, yet its message arrives without AWSTraceHeader; only a String-typed one is delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-sqs-trtype-"),
                           tags={"sim2real": "trace-header-declared-types"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_FOUND))

    for body, (data_type, value, is_binary) in _SENDS.items():
        attr = {"DataType": data_type}
        attr["BinaryValue" if is_binary else "StringValue"] = value.encode() if is_binary else value
        sent = sqs.send_message(QueueUrl=url, MessageBody=body,
                                MessageSystemAttributes={"AWSTraceHeader": attr})
        want = _system_digest(data_type, value.encode(), is_binary)
        got = sent.get("MD5OfMessageSystemAttributes")
        assert got == want, f"{body!r}: MD5OfMessageSystemAttributes {got!r}, computed {want!r}"

    arrived = _drain(sqs, url, set(_SENDS))
    traced = {body: msg.get("Attributes", {}).get("AWSTraceHeader") for body, msg in arrived.items()}
    expected = {body: (_HEADER if body == "declared String" else None) for body in _SENDS}
    assert traced == expected, f"AWSTraceHeader on delivery {traced!r}, expected {expected!r}"


def _system_digest(data_type: str, value: bytes, is_binary: bool) -> str:
    """MD5 over the length-prefixed name, type, transport byte and value of one attribute."""
    name = b"AWSTraceHeader"
    kind = data_type.encode()
    packed = struct.pack(">I", len(name)) + name + struct.pack(">I", len(kind)) + kind
    packed += bytes([2 if is_binary else 1]) + struct.pack(">I", len(value)) + value
    return hashlib.md5(packed).hexdigest()


def _drain(sqs, url: str, bodies: set[str], budget_s: float = 60.0) -> dict:
    """Receive and delete until every body in ``bodies`` arrived; body -> message."""
    arrived: dict = {}
    deadline = time.monotonic() + budget_s
    while not bodies <= set(arrived) and time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    MessageSystemAttributeNames=["AWSTraceHeader"])
        for msg in batch.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            arrived[msg["Body"]] = msg
    missing = sorted(bodies - set(arrived))
    assert not missing, f"never delivered within {budget_s}s: {missing!r}; got {sorted(arrived)!r}"
    return arrived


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
