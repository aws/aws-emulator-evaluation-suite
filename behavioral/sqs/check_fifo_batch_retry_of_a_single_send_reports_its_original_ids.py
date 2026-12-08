"""fifo-batch-retry-of-a-single-send-reports-its-original-ids."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-retry-of-a-single-send-reports-its-original-ids"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str, want: int, budget_s: float = 60.0) -> list:
    """Receive and delete until ``want`` distinct messages arrived, then one more empty poll."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while len(seen) < want and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in resp.get("Messages", []):
            seen.setdefault(m["MessageId"], m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for m in extra.get("Messages", []):
        seen.setdefault(m["MessageId"], m)
    return list(seen.values())


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO SendMessage retried as a SendMessageBatch entry with the same dedup id succeeds with
    the first send's MessageId and SequenceNumber, while a fresh-id sibling is enqueued; the queue
    then holds exactly the two distinct messages.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifo-retry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    first_body, fresh_body = "order-placed-first", "order-placed-second"
    first = sqs.send_message(
        QueueUrl=url, MessageBody=first_body, MessageGroupId="orders",
        MessageDeduplicationId="dedup-original",
    )

    batch = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "retry", "MessageBody": first_body, "MessageGroupId": "orders",
             "MessageDeduplicationId": "dedup-original"},
            {"Id": "fresh", "MessageBody": fresh_body, "MessageGroupId": "orders",
             "MessageDeduplicationId": "dedup-fresh"},
        ],
    )
    assert batch.get("Failed", []) == [], f"batch reported failed entries: {batch.get('Failed')!r}"
    ok = {e["Id"]: e for e in batch["Successful"]}
    assert set(ok) == {"retry", "fresh"}, f"successful entry ids were {sorted(ok)!r}"

    retry, fresh = ok["retry"], ok["fresh"]
    assert retry["MessageId"] == first["MessageId"], (
        "the retried entry reported a MessageId other than the original send's "
        f"(equal={retry['MessageId'] == first['MessageId']})"
    )
    assert retry["SequenceNumber"] == first["SequenceNumber"], (
        f"retried entry SequenceNumber {retry['SequenceNumber']!r} != "
        f"original {first['SequenceNumber']!r}"
    )
    want_md5 = hashlib.md5(first_body.encode()).hexdigest()
    assert retry["MD5OfMessageBody"] == want_md5, (
        f"retried entry MD5OfMessageBody {retry['MD5OfMessageBody']!r} != {want_md5!r}"
    )
    assert fresh["MessageId"] != first["MessageId"], "the fresh entry reused the original MessageId"
    assert int(fresh["SequenceNumber"]) > int(first["SequenceNumber"]), (
        f"fresh SequenceNumber {fresh['SequenceNumber']!r} is not after "
        f"the original {first['SequenceNumber']!r}"
    )

    got = _drain(sqs, url, want=2)
    by_id = {m["MessageId"]: m["Body"] for m in got}
    assert by_id == {first["MessageId"]: first_body, fresh["MessageId"]: fresh_body}, (
        f"queue delivered {len(got)} message(s) with bodies {sorted(by_id.values())!r}; "
        f"expected exactly {[first_body, fresh_body]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
