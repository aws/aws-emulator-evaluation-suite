"""fifo-message-id-is-assigned-per-accepted-message-and-reaches-the-consumer."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-message-id-is-assigned-per-accepted-message-and-reaches-the-consumer"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_GROUP_ID = "ledger"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _consume(sqs, url, count: int, budget_s: float) -> list[dict]:
    """The first ``count`` distinct messages in delivery order, each deleted after it is read."""
    got: dict[str, dict] = {}
    deadline = time.monotonic() + budget_s
    while len(got) < count:
        for m in sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=["SequenceNumber", "MessageDeduplicationId", "MessageGroupId"],
        ).get("Messages", []):
            got.setdefault(m["MessageId"], m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if len(got) < count and time.monotonic() > deadline:
            raise AssertionError(f"only {len(got)} of {count} messages arrived within {budget_s}s")
    return list(got.values())


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO queue mints its own MessageId for every accepted send, single or batched, distinct
    from the caller's deduplication and entry ids; the consumer receives each message under that id
    and SequenceNumber, in send order, and a new deduplication id for the same body gets a new id.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-message-identifiers.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifoid-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{name}"), f"queue URL has an unexpected form: {url!r}"

    run_id = uuid.uuid4().hex[:8]
    sent: list[dict] = []  # body, dedup id, MessageId, SequenceNumber in send order
    for i in range(3):
        body, dedup = f"entry-{i}-{run_id}", str(uuid.uuid4())
        r = sqs.send_message(
            QueueUrl=url, MessageBody=body, MessageGroupId=_GROUP_ID, MessageDeduplicationId=dedup
        )
        sent.append({"body": body, "dedup": dedup, "id": r.get("MessageId"), "seq": r.get("SequenceNumber")})

    batch_dedups = {"first": str(uuid.uuid4()), "second": str(uuid.uuid4())}
    batch = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": entry, "MessageBody": f"batch-{entry}-{run_id}", "MessageGroupId": _GROUP_ID,
             "MessageDeduplicationId": dedup}
            for entry, dedup in batch_dedups.items()
        ],
    )
    assert not batch.get("Failed"), f"the FIFO batch had failed entries: {batch.get('Failed')!r}"
    by_entry = {e["Id"]: e for e in batch.get("Successful", [])}
    assert sorted(by_entry) == ["first", "second"], f"batch Successful ids were {sorted(by_entry)!r}"
    for entry, dedup in batch_dedups.items():
        e = by_entry[entry]
        sent.append({"body": f"batch-{entry}-{run_id}", "dedup": dedup,
                     "id": e.get("MessageId"), "seq": e.get("SequenceNumber")})

    for s in sent:
        assert isinstance(s["id"], str) and _UUID.fullmatch(s["id"]), (
            f"{s['body']}: MessageId {s['id']!r} is not a lower-case UUID"
        )
        assert s["id"] != s["dedup"], f"{s['body']}: MessageId echoes the deduplication id {s['dedup']!r}"
        assert isinstance(s["seq"], str) and s["seq"].isdigit(), (
            f"{s['body']}: SequenceNumber {s['seq']!r} is not a digit string"
        )
    ids = [s["id"] for s in sent]
    assert len(set(ids)) == len(ids), f"MessageIds repeat across distinct sends: {ids!r}"
    assert not set(ids) & set(batch_dedups), f"a batch MessageId equals a caller entry id: {ids!r}"
    seqs = [int(s["seq"]) for s in sent]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs), (
        f"SequenceNumbers within one group do not increase in send order: {seqs!r}"
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(20.0, min(90.0, left - 60))
    received = _consume(sqs, url, len(sent), budget)
    got = [(m["Body"], m["MessageId"], m["Attributes"].get("SequenceNumber"),
            m["Attributes"].get("MessageDeduplicationId"), m["Attributes"].get("MessageGroupId"))
           for m in received]
    want = [(s["body"], s["id"], s["seq"], s["dedup"], _GROUP_ID) for s in sent]
    assert got == want, f"the consumer received {got!r}; expected, in send order, {want!r}"

    # Same body, fresh deduplication id: a new message, so a new id.
    again_dedup = str(uuid.uuid4())
    again = sqs.send_message(QueueUrl=url, MessageBody=sent[0]["body"], MessageGroupId=_GROUP_ID,
                             MessageDeduplicationId=again_dedup)
    again_id = again.get("MessageId")
    assert isinstance(again_id, str) and _UUID.fullmatch(again_id), f"resend MessageId {again_id!r} is not a UUID"
    assert again_id not in ids, (
        f"a resend of {sent[0]['body']!r} under a new deduplication id reused an earlier MessageId {again_id!r}"
    )
    assert int(again["SequenceNumber"]) > seqs[-1], (
        f"the resend's SequenceNumber {again['SequenceNumber']!r} does not follow {seqs[-1]!r}"
    )
    [resent_msg] = _consume(sqs, url, 1, budget)
    assert (resent_msg["Body"], resent_msg["MessageId"]) == (sent[0]["body"], again_id), (
        f"the resend arrived as {(resent_msg['Body'], resent_msg['MessageId'])!r}, "
        f"expected {(sent[0]['body'], again_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
