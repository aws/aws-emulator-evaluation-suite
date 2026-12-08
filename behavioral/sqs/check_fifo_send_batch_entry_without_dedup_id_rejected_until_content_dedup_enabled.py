"""fifo-send-batch-entry-without-dedup-id-rejected-until-content-dedup-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-batch-entry-without-dedup-id-rejected-until-content-dedup-enabled"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]


def _drop_queue(sqs, url):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _batch_outcome(sqs, url, entries):
    """``("refused", code, message)`` for a refused request, else ``("sent", ok_ids, failed)``."""
    try:
        resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)
    except ClientError as exc:
        return "refused", exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    failed = sorted((f["Id"], f["Code"], f.get("Message")) for f in resp.get("Failed", []))
    return "sent", sorted(s["Id"] for s in resp.get("Successful", [])), failed


def _drain(sqs, url, want, *, budget_s=60.0):
    """Receive and delete until ``want`` bodies are held; returns them in receive order."""
    bodies = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want:
        assert time.monotonic() < deadline, f"received only {bodies!r} of {want} within {budget_s} s"
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO batch entry with no MessageDeduplicationId is refused while the queue lacks content-based
    deduplication, sending none of its siblings; once it is enabled, the identical batch is sent.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/using-messagededuplicationid-property.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-batchdedup-") + ".fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    # Control: with every entry carrying an id, the batch is sent whole.
    with_ids = [
        {"Id": f"e{i}", "MessageBody": f"invoice-{i}", "MessageGroupId": "ledger",
         "MessageDeduplicationId": f"invoice-{i}"}
        for i in range(3)
    ]
    sent = _batch_outcome(sqs, url, with_ids)
    assert sent == ("sent", ["e0", "e1", "e2"], []), f"a batch with every dedup id gave {sent!r}"
    first = _drain(sqs, url, 3)
    assert first == ["invoice-0", "invoice-1", "invoice-2"], f"the control batch was received as {first!r}"

    # Break one thing: the middle entry carries no id.
    broken = [
        {"Id": "e0", "MessageBody": "receipt-0", "MessageGroupId": "ledger", "MessageDeduplicationId": "receipt-0"},
        {"Id": "e1", "MessageBody": "receipt-1", "MessageGroupId": "ledger"},
        {"Id": "e2", "MessageBody": "receipt-2", "MessageGroupId": "ledger", "MessageDeduplicationId": "receipt-2"},
    ]
    got = _batch_outcome(sqs, url, broken)
    assert got == (
        "refused", "InvalidParameterValue",
        "The queue should either have ContentBasedDeduplication enabled or MessageDeduplicationId provided explicitly",
    ), f"a batch with an entry lacking a dedup id gave {got!r}"

    # Effect absent: neither sibling of the refused entry was enqueued.
    leaked = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3).get("Messages", [])
    assert leaked == [], f"the refused batch enqueued {[m['Body'] for m in leaked]!r}"
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
    assert counts == empty, f"after the refused batch the queue reports {counts!r}"

    # Restore: enabling content-based deduplication makes the identical batch acceptable.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"ContentBasedDeduplication": "true"})
    deadline = time.monotonic() + 60
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ContentBasedDeduplication"])["Attributes"]
        if attrs == {"ContentBasedDeduplication": "true"}:
            break
        assert time.monotonic() < deadline, f"ContentBasedDeduplication read back {attrs!r}"
        time.sleep(2)
    again = _batch_outcome(sqs, url, broken)
    assert again == ("sent", ["e0", "e1", "e2"], []), f"the same batch under content dedup gave {again!r}"
    later = _drain(sqs, url, 3)
    assert later == ["receipt-0", "receipt-1", "receipt-2"], f"the restored batch was received as {later!r}"
    extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=3).get("Messages", [])
    assert extra == [], f"beyond the restored batch the queue held {[m['Body'] for m in extra]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
