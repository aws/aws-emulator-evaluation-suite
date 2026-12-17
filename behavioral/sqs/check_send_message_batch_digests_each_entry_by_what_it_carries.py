"""send-message-batch-digests-each-entry-by-what-it-carries."""
from __future__ import annotations

import hashlib
import re
import struct

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-digests-each-entry-by-what-it-carries"
GROUP = "representation"
SERVICES = ["sqs"]

_TRACE = "Root=1-6f1e2d3c-0a1b2c3d4e5f60718293a4b5;Parent=1a2b3c4d5e6f7a8b;Sampled=1"
_ATTRS = {
    "region-code": {"DataType": "String", "StringValue": "west"},
    "Attempt": {"DataType": "Number", "StringValue": "42"},
    "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x01\xfe\xff"},
    "label": {"DataType": "String.label", "StringValue": "tagged"},
}
_MESSAGE_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SYS = {"AWSTraceHeader": {"DataType": "String", "StringValue": _TRACE}}


def _field(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _digest(attrs: dict) -> str:
    """MD5 over the attributes sorted by name: name, type, transport byte and value, each sized."""
    buf = b""
    for name in sorted(attrs):
        attr = attrs[name]
        buf += _field(name.encode()) + _field(attr["DataType"].encode())
        if attr["DataType"].startswith("Binary"):
            buf += b"\x02" + _field(attr["BinaryValue"])
        else:
            buf += b"\x01" + _field(attr["StringValue"].encode())
    return hashlib.md5(buf).hexdigest()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_each(sqs, url: str, count: int) -> dict:
    """Messages by body from ``count`` one-message long polls, each deleted once read."""
    got: dict = {}
    for _ in range(count):
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=20,
            MessageAttributeNames=["All"], MessageSystemAttributeNames=["AWSTraceHeader"],
        ).get("Messages", []):
            got[m["Body"]] = m
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each SendMessageBatch Successful entry carries the body digest, and an attribute or system
    attribute digest only when that entry sent some, each recomputable from the documented
    encoding; every received message has the MessageId its entry was given.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-batchmd5-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    entries = [
        {"Id": "plain", "MessageBody": "body of the plain entry"},
        {"Id": "attrs", "MessageBody": "body with attributes", "MessageAttributes": _ATTRS},
        {"Id": "traced", "MessageBody": "body with a trace header",
         "MessageSystemAttributes": _SYS},
        {"Id": "both", "MessageBody": "body with attributes and a trace header",
         "MessageAttributes": _ATTRS, "MessageSystemAttributes": _SYS},
    ]
    resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)
    assert not resp.get("Failed"), f"SendMessageBatch reported Failed entries {resp.get('Failed')!r}"
    by_id = {e["Id"]: e for e in resp["Successful"]}
    assert sorted(by_id) == sorted(e["Id"] for e in entries), (
        f"Successful Ids were {sorted(by_id)!r}, expected {sorted(e['Id'] for e in entries)!r}"
    )
    message_ids = [e["MessageId"] for e in by_id.values()]
    assert len(set(message_ids)) == len(entries), (
        f"expected {len(entries)} distinct MessageIds, got {len(set(message_ids))}"
    )
    malformed = sorted(i for i, e in by_id.items() if not _MESSAGE_ID.match(e["MessageId"]))
    assert not malformed, f"entries {malformed!r} carry a MessageId that is not a lowercase UUID"

    for sent in entries:
        got = by_id[sent["Id"]]
        body_md5 = hashlib.md5(sent["MessageBody"].encode()).hexdigest()
        assert got["MD5OfMessageBody"] == body_md5, (
            f"{sent['Id']}: MD5OfMessageBody {got['MD5OfMessageBody']!r}, expected {body_md5!r}"
        )
        want_attrs = _digest(sent["MessageAttributes"]) if "MessageAttributes" in sent else None
        assert got.get("MD5OfMessageAttributes") == want_attrs, (
            f"{sent['Id']}: MD5OfMessageAttributes {got.get('MD5OfMessageAttributes')!r}, "
            f"expected {want_attrs!r}"
        )
        want_sys = (_digest(sent["MessageSystemAttributes"])
                    if "MessageSystemAttributes" in sent else None)
        assert got.get("MD5OfMessageSystemAttributes") == want_sys, (
            f"{sent['Id']}: MD5OfMessageSystemAttributes "
            f"{got.get('MD5OfMessageSystemAttributes')!r}, expected {want_sys!r}"
        )

    received = _receive_each(sqs, url, len(entries))
    for sent in entries:
        msg = received.get(sent["MessageBody"])
        assert msg is not None, f"{sent['Id']}: its body never arrived; got {sorted(received)!r}"
        assert msg["MessageId"] == by_id[sent["Id"]]["MessageId"], (
            f"{sent['Id']}: received under a MessageId other than the one the batch returned"
        )
        assert msg.get("MD5OfMessageAttributes") == by_id[sent["Id"]].get("MD5OfMessageAttributes"), (
            f"{sent['Id']}: received MD5OfMessageAttributes {msg.get('MD5OfMessageAttributes')!r}, "
            f"batch said {by_id[sent['Id']].get('MD5OfMessageAttributes')!r}"
        )
        trace = msg.get("Attributes", {}).get("AWSTraceHeader")
        want_trace = _TRACE if "MessageSystemAttributes" in sent else None
        assert trace == want_trace, f"{sent['Id']}: AWSTraceHeader {trace!r}, expected {want_trace!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
