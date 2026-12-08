"""number-attribute-reads-back-normalized-and-its-digest-follows."""
from __future__ import annotations

import hashlib
import struct
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "number-attribute-reads-back-normalized-and-its-digest-follows"
GROUP = "message-attributes"
SERVICES = ["sqs"]

# Non-canonical spellings: padded zeros, an explicit plus, a negative zero, an exponent.
_SPELLINGS = ("007.500", "-00.10", "+5", "-0", "12.50E2", "100.0")
_ATTR = "qty"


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


def _canonical(value: str) -> str:
    """Leading and trailing zeros, a plus sign and an exponent removed; zero has no sign."""
    number = Decimal(value)
    if number == 0:
        return "0"
    return format(number.normalize(), "f")


def _digest(name: str, value: str) -> str:
    """MD5 of one Number attribute in the documented length-prefixed attribute encoding."""
    buf = b""
    for part in (name, "Number"):
        raw = part.encode("utf-8")
        buf += struct.pack(">I", len(raw)) + raw
    raw = value.encode("utf-8")
    buf += b"\x01" + struct.pack(">I", len(raw)) + raw
    return hashlib.md5(buf).hexdigest()


def _drain(sqs, url: str, want: int) -> dict:
    """Body -> (stored value, MD5OfMessageAttributes) for each message, deleting as read."""
    seen: dict = {}
    for _ in range(15):
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                   MessageAttributeNames=["All"])
        batch = resp.get("Messages", [])
        for msg in batch:
            seen[msg["Body"]] = (msg["MessageAttributes"][_ATTR]["StringValue"],
                                 msg["MD5OfMessageAttributes"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(seen) >= want and not batch:
            return seen
        time.sleep(1)
    raise AssertionError(f"received {sorted(seen)!r} before the drain budget ran out")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Number attribute is stored in canonical form: SendMessage digests the value as sent, while
    ReceiveMessage returns the zero-stripped value and digests that, so the two MD5s differ.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-numnorm-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    for index, spelling in enumerate(_SPELLINGS):
        sent = sqs.send_message(
            QueueUrl=url, MessageBody=f"m{index}",
            MessageAttributes={_ATTR: {"DataType": "Number", "StringValue": spelling}})
        want = _digest(_ATTR, spelling)
        assert sent["MD5OfMessageAttributes"] == want, (
            f"SendMessage digest for {spelling!r} was {sent['MD5OfMessageAttributes']!r}, "
            f"expected {want!r} over the value as sent"
        )

    stored = _drain(sqs, url, len(_SPELLINGS))
    assert sorted(stored) == sorted(f"m{i}" for i in range(len(_SPELLINGS))), (
        f"received bodies {sorted(stored)!r}, expected one per spelling sent"
    )
    for index, spelling in enumerate(_SPELLINGS):
        value, md5 = stored[f"m{index}"]
        canon = _canonical(spelling)
        assert value == canon, f"{spelling!r} read back as {value!r}, expected {canon!r}"
        assert md5 == _digest(_ATTR, canon), (
            f"ReceiveMessage digest for {spelling!r} was {md5!r}, expected "
            f"{_digest(_ATTR, canon)!r} over the stored {canon!r}"
        )
        assert md5 != _digest(_ATTR, spelling), (
            f"ReceiveMessage digest for {spelling!r} matched the value as sent, not as stored"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
