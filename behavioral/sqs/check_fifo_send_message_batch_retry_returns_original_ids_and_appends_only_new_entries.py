"""fifo-send-message-batch-retry-returns-original-ids-and-appends-only-new-entries."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-send-message-batch-retry-returns-original-ids-and-appends-only-new-entries"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _take_everything(sqs, url: str, *, budget_s: float = 60.0) -> list:
    """Bodies received (and deleted) in order, stopping after two empty long polls in a row."""
    bodies: list = []
    empty_polls = 0
    deadline = time.monotonic() + budget_s
    while empty_polls < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"still receiving after {budget_s}s: {bodies!r}")
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", [])
        if not msgs:
            empty_polls += 1
            continue
        empty_polls = 0
        for msg in msgs:
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _by_id(resp: dict) -> dict:
    failed = resp.get("Failed", [])
    assert failed == [], f"batch reported failed entries: {failed!r}"
    return {e["Id"]: e for e in resp["Successful"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Resending a FIFO SendMessageBatch with one entry added reports the original MessageId and
    SequenceNumber for the already-accepted entries, and the group gains only the new message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-batchretry-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    lines = {k: f"line-{k}-{name}" for k in ("alpha", "beta", "gamma")}

    def entry(entry_id: str, key: str) -> dict:
        return {"Id": entry_id, "MessageBody": lines[key], "MessageGroupId": "ledger",
                "MessageDeduplicationId": f"dd-{key}"}

    original = _by_id(sqs.send_message_batch(
        QueueUrl=url, Entries=[entry("e1", "alpha"), entry("e2", "beta")]))
    assert set(original) == {"e1", "e2"}, f"first batch answered entries {sorted(original)!r}"

    retry = _by_id(sqs.send_message_batch(
        QueueUrl=url,
        Entries=[entry("r1", "alpha"), entry("r2", "beta"), entry("r3", "gamma")],
    ))
    assert set(retry) == {"r1", "r2", "r3"}, f"retry batch answered entries {sorted(retry)!r}"

    for new_id, old_id in (("r1", "e1"), ("r2", "e2")):
        for field in ("MessageId", "SequenceNumber"):
            assert retry[new_id][field] == original[old_id][field], (
                f"retried entry {new_id} {field} {retry[new_id][field]!r} != the first batch's "
                f"{original[old_id][field]!r}"
            )
    assert retry["r3"]["MessageId"] not in {e["MessageId"] for e in original.values()}, (
        "the new entry reused a MessageId of an earlier message"
    )
    assert int(retry["r3"]["SequenceNumber"]) > int(original["e2"]["SequenceNumber"]), (
        f"new entry SequenceNumber {retry['r3']['SequenceNumber']!r} is not after the last "
        f"accepted one {original['e2']['SequenceNumber']!r}"
    )

    want = [lines["alpha"], lines["beta"], lines["gamma"]]
    got = _take_everything(sqs, url)
    assert got == want, f"queue delivered {got!r}, expected each line once in order {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
