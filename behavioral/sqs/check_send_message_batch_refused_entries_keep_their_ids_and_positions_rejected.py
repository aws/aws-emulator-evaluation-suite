"""send-message-batch-refused-entries-keep-their-ids-and-positions-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-refused-entries-keep-their-ids-and-positions-rejected"
GROUP = "partial-batch"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_ALLOWED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessageBatch reports each refused entry under its own request Id, two refusals of one
    cause told apart by the 1-based position their message names, and each accepted Id carries
    the MessageId and body digest of its own message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-smbpos-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    entries = [
        {"Id": "q7", "MessageBody": "parcel-seven"},
        {"Id": "c2", "MessageBody": ""},
        {"Id": "m5", "MessageBody": "parcel-five"},
        {"Id": "a9", "MessageBody": ""},
        {"Id": "x1", "MessageBody": "parcel-\x02-stx"},
        {"Id": "k3", "MessageBody": "parcel-three"},
    ]
    resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)

    rows = {f["Id"]: (f["Code"], f.get("Message"), f["SenderFault"]) for f in resp["Failed"]}
    want = {
        "c2": ("EmptyValue", "No Value Found for SendMessageBatchRequestEntry.2.MessageBody.", True),
        "a9": ("EmptyValue", "No Value Found for SendMessageBatchRequestEntry.4.MessageBody.", True),
        "x1": (
            "InvalidMessageContents",
            f"Invalid binary character '#x2' was found in the message body, the set of allowed "
            f"characters is {_ALLOWED}.",
            True,
        ),
    }
    assert len(resp["Failed"]) == 3, f"Failed has {len(resp['Failed'])} rows, expected 3"
    for eid, row in want.items():
        assert rows.get(eid) == row, f"entry {eid!r}: Failed row {rows.get(eid)!r}, expected {row!r}"

    sent = {e["Id"]: e["MessageBody"] for e in entries if e["Id"] not in want}
    ok = {s["Id"]: s for s in resp["Successful"]}
    assert set(ok) == set(sent), f"Successful Ids {sorted(ok)!r}, expected {sorted(sent)!r}"
    for eid, body in sent.items():
        digest = hashlib.md5(body.encode()).hexdigest()
        assert ok[eid]["MD5OfMessageBody"] == digest, (
            f"entry {eid!r}: MD5OfMessageBody {ok[eid]['MD5OfMessageBody']!r}, digest of its body {digest!r}"
        )

    # Each accepted Id's MessageId is the id of the message holding that entry's body.
    by_id: dict[str, str] = {}
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 20)
    while len(by_id) < len(sent):
        if time.monotonic() > deadline:
            raise AssertionError(f"received only {sorted(by_id.values())!r} of {sorted(sent.values())!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            by_id[m["MessageId"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    pairs = {ok[eid]["MessageId"]: body for eid, body in sent.items()}
    assert by_id == pairs, (
        f"received {len(by_id)} message(s) whose id-to-body pairing differs from the Successful rows: "
        f"bodies {sorted(by_id.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
