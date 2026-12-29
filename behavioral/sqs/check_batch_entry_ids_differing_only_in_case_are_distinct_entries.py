"""batch-entry-ids-differing-only-in-case-are-distinct-entries."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-entry-ids-differing-only-in-case-are-distinct-entries"
GROUP = "batch-ids"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REPEATED = ("repeat-one", "repeat-two")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the batch was expected to be refused, but it returned {result!r}")


def _collect(sqs, url, wanted: set[str], budget_s: float) -> dict[str, dict]:
    """Receive until every body in ``wanted`` has arrived once; body -> message."""
    got: dict[str, dict] = {}
    deadline = time.monotonic() + budget_s
    while not wanted <= set(got):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bodies {sorted(wanted - set(got))!r} never arrived within {budget_s:.0f}s"
            )
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=300
        ).get("Messages", []):
            got.setdefault(m["Body"], m)
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Batch entry Ids are compared case-sensitively: SendMessageBatch and DeleteMessageBatch accept
    Ids that differ only in case as separate entries, while an exact repeat refuses the batch.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-caseid-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    off = ctx.published_url_mismatch(
        url, labels=("sqs", ctx.region), path=rf"/{ctx.account}/{re.escape(name)}"
    )
    assert off is None, f"CreateQueue returned a QueueUrl not of the queue's form: {off}"

    # The exact repeat of one Id is refused as a whole; neither body is ever delivered.
    code, message = _refusal(lambda: sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "order", "MessageBody": _REPEATED[0]},
        {"Id": "order", "MessageBody": _REPEATED[1]},
    ]))
    assert (code, message) == (
        "AWS.SimpleQueueService.BatchEntryIdsNotDistinct", "Id order repeated."
    ), f"an exact repeated Id answered {(code, message)!r}"

    bodies = {"order": "lower-case-entry", "Order": "title-case-entry", "ORDER": "upper-case-entry"}
    sent = sqs.send_message_batch(
        QueueUrl=url, Entries=[{"Id": i, "MessageBody": b} for i, b in bodies.items()]
    )
    assert sent.get("Failed", []) == [], f"case-variant Ids had failed entries: {sent['Failed']!r}"
    by_id = {e["Id"]: e for e in sent["Successful"]}
    assert set(by_id) == set(bodies), (
        f"Successful entries carry Ids {sorted(by_id)!r}, expected {sorted(bodies)!r}"
    )
    for entry_id, body in bodies.items():
        digest = hashlib.md5(body.encode()).hexdigest()
        assert by_id[entry_id]["MD5OfMessageBody"] == digest, (
            f"entry {entry_id!r} reported body digest {by_id[entry_id]['MD5OfMessageBody']!r}, "
            f"its own body hashes to {digest!r}"
        )
    for entry_id, entry in by_id.items():
        mid = entry["MessageId"]
        assert isinstance(mid, str) and re.fullmatch(_UUID, mid), (
            f"entry {entry_id!r} reported a MessageId that is not a UUID: {mid!r}"
        )
    message_ids = {e["MessageId"] for e in by_id.values()}
    assert len(message_ids) == len(bodies), (
        f"{len(bodies)} entries produced {len(message_ids)} distinct MessageIds"
    )

    left = ctx.time_left()
    left = 120.0 if left is None else left
    got = _collect(sqs, url, set(bodies.values()), max(10.0, min(60.0, left - 30)))
    for entry_id, body in bodies.items():
        assert got[body]["MessageId"] == by_id[entry_id]["MessageId"], (
            f"body {body!r} arrived under a MessageId other than the one entry {entry_id!r} reported"
        )
        handle = got[body]["ReceiptHandle"]
        assert isinstance(handle, str) and 0 < len(handle) <= 1024, (
            f"body {body!r} arrived with a ReceiptHandle that is not a string of 1 to 1024 "
            f"characters: {type(handle).__name__}"
        )
    arrived = sorted(set(_REPEATED) & set(got))
    assert arrived == [], f"bodies {arrived!r} of the refused batch were delivered"

    # DeleteMessageBatch keys its result by the same case-sensitive Ids; the queue then empties,
    # so the refused batch left nothing behind either.
    deleted = sqs.delete_message_batch(QueueUrl=url, Entries=[
        {"Id": i, "ReceiptHandle": got[b]["ReceiptHandle"]} for i, b in bodies.items()
    ])
    assert deleted.get("Failed", []) == [], f"case-variant delete Ids failed: {deleted['Failed']!r}"
    assert {e["Id"] for e in deleted["Successful"]} == set(bodies), (
        f"DeleteMessageBatch answered Ids {sorted(e['Id'] for e in deleted['Successful'])!r}"
    )

    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    counts = (attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])
    deadline = time.monotonic() + 60
    while counts != ("0", "0"):
        assert time.monotonic() < deadline, f"queue still counts {counts!r} after the deletes"
        time.sleep(2)
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        counts = (attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
