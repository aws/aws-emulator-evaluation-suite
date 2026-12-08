"""content-based-dedup-hash-ignores-group-id-and-trace-header."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-based-dedup-hash-ignores-group-id-and-trace-header"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trace_header(seed: str) -> str:
    """A well-formed X-Ray trace header whose ids derive from ``seed``."""
    digest = hashlib.sha256(seed.encode()).hexdigest()
    return f"Root=1-{digest[:8]}-{digest[8:32]};Parent={digest[32:48]};Sampled=1"


def _drain(sqs, url: str, want: int, budget_s: float = 60.0) -> list[dict]:
    """Receive and delete until ``want`` messages arrived or the budget runs out."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while len(got) < want and time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["All"],
        ).get("Messages", [])
        for msg in batch:
            got.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Content-based FIFO dedup hashes the body alone: the same body resent under another message
    group and another AWSTraceHeader is swallowed, and the first send's group and header survive.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cbd-grp-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    body = f"order placed {name}"
    other_body = f"order shipped {name}"
    header_a = _trace_header(name + "/a")
    header_b = _trace_header(name + "/b")

    first = sqs.send_message(
        QueueUrl=url, MessageBody=body, MessageGroupId="alpha",
        MessageSystemAttributes={"AWSTraceHeader": {"DataType": "String", "StringValue": header_a}},
    )
    repeat = sqs.send_message(
        QueueUrl=url, MessageBody=body, MessageGroupId="beta",
        MessageSystemAttributes={"AWSTraceHeader": {"DataType": "String", "StringValue": header_b}},
    )
    assert repeat["MessageId"] == first["MessageId"], (
        f"same body in another group got MessageId {repeat['MessageId']!r}, "
        f"expected the first send's {first['MessageId']!r}"
    )
    assert repeat["SequenceNumber"] == first["SequenceNumber"], (
        f"deduplicated send answered SequenceNumber {repeat['SequenceNumber']!r}, "
        f"expected {first['SequenceNumber']!r}"
    )

    control = sqs.send_message(QueueUrl=url, MessageBody=other_body, MessageGroupId="beta")
    assert control["MessageId"] != first["MessageId"], (
        "a different body in group beta was deduplicated against the first message"
    )

    got = _drain(sqs, url, 2)
    by_body = {m["Body"]: m for m in got}
    assert sorted(m["Body"] for m in got) == sorted([body, other_body]), (
        f"received bodies {[m['Body'] for m in got]!r}, expected exactly one of each of "
        f"{[body, other_body]!r}"
    )
    kept = by_body[body]
    assert kept["MessageId"] == first["MessageId"], (
        f"delivered copy has MessageId {kept['MessageId']!r}, expected {first['MessageId']!r}"
    )
    assert kept["Attributes"].get("MessageGroupId") == "alpha", (
        f"delivered copy is in group {kept['Attributes'].get('MessageGroupId')!r}, expected 'alpha'"
    )
    assert kept["Attributes"].get("AWSTraceHeader") == header_a, (
        f"delivered copy carries trace header {kept['Attributes'].get('AWSTraceHeader')!r}, "
        f"expected the first send's {header_a!r}"
    )
    expected_id = hashlib.sha256(body.encode()).hexdigest()
    assert kept["Attributes"].get("MessageDeduplicationId") == expected_id, (
        f"delivered MessageDeduplicationId {kept['Attributes'].get('MessageDeduplicationId')!r}, "
        f"expected the body's SHA-256 {expected_id!r}"
    )
    assert by_body[other_body]["Attributes"].get("MessageGroupId") == "beta", (
        f"control message landed in group "
        f"{by_body[other_body]['Attributes'].get('MessageGroupId')!r}, expected 'beta'"
    )

    leftover = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert leftover.get("Messages", []) == [], (
        f"a long poll after the drain returned {leftover.get('Messages')!r}; the beta duplicate "
        "must never be delivered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
