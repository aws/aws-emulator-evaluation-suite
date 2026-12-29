"""send-message-batch-entry-with-a-miscased-attribute-type-fails-alone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-entry-with-a-miscased-attribute-type-fails-alone-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_MISSING_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A delete for ``ctx.on_cleanup`` that raises unless the failure is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_usable(sqs, url: str) -> None:
    """A new queue may answer as nonexistent for a moment; read it until it is served (bounded)."""
    for attempt in range(8):
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In SendMessageBatch an entry whose attribute type is 'number' fails on its own with a sender
    fault naming the supported prefixes, while its neighbours typed 'Number' are sent and delivered.
    The failed entry is looked for until a corrected twin sent in a later call has arrived.
    """
    sqs = ctx.client("sqs")
    qname = ctx.unique_name("sim2real-behav-batchdt-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _MISSING_QUEUE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{qname}"), f"queue URL {url!r} lacks its name"
    _until_usable(sqs, url)

    entries = [
        {"Id": "first", "MessageBody": "entry-first",
         "MessageAttributes": {"Qty": {"DataType": "Number", "StringValue": "1"}}},
        {"Id": "lowercase", "MessageBody": "entry-lowercase",
         "MessageAttributes": {"Qty": {"DataType": "number", "StringValue": "2"}}},
        {"Id": "last", "MessageBody": "entry-last",
         "MessageAttributes": {"Qty": {"DataType": "Number", "StringValue": "3"}}},
    ]
    reply = sqs.send_message_batch(QueueUrl=url, Entries=entries)

    ok = sorted(e["Id"] for e in reply.get("Successful", []))
    assert ok == ["first", "last"], f"successful entry ids were {ok!r}, expected ['first', 'last']"
    failed = [
        {k: f.get(k) for k in ("Id", "SenderFault", "Code", "Message")} for f in reply.get("Failed", [])
    ]
    want = [{
        "Id": "lowercase", "SenderFault": True, "Code": "InvalidParameterValue",
        "Message": "The type of message (user) attribute 'Qty' is invalid. You must use only the "
                   "following supported type prefixes: Binary, Number, String.",
    }]
    assert failed == want, f"failed entries were {failed!r}, expected {want!r}"
    ids = {e["Id"]: e["MessageId"] for e in reply["Successful"]}
    assert all(len(v) == 36 for v in ids.values()), f"successful entries carry odd message ids {ids!r}"

    # The same entry, correctly cased, now goes through in a later call.
    again = sqs.send_message_batch(QueueUrl=url, Entries=[{
        "Id": "lowercase", "MessageBody": "entry-corrected",
        "MessageAttributes": {"Qty": {"DataType": "Number", "StringValue": "2"}},
    }])
    assert not again.get("Failed") and [e["Id"] for e in again["Successful"]] == ["lowercase"], (
        f"the corrected entry was not accepted: {again!r}"
    )

    left = ctx.time_left()
    wait = max(5.0, min(60.0, (600.0 if left is None else left) - 20.0))
    deadline = time.monotonic() + wait
    accepted = {"entry-first", "entry-last", "entry-corrected"}
    got: dict[str, str] = {}
    empty_polls = 0
    # A standard queue has no order: after every accepted body is in, keep long-polling until two
    # receives in a row come back empty, so a stored failed entry still has a chance to surface.
    while not accepted <= set(got) or empty_polls < 2:
        assert time.monotonic() < deadline, f"accepted entries not all received in {wait:.0f}s: {sorted(got)!r}"
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120,
            MessageAttributeNames=["Qty"],
        ).get("Messages", [])
        empty_polls = 0 if batch else empty_polls + 1
        for msg in batch:
            got[msg["Body"]] = msg["MessageAttributes"]["Qty"]["StringValue"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])

    assert "entry-lowercase" not in got, f"the failed entry was delivered: {got!r}"
    assert got == {"entry-first": "1", "entry-last": "3", "entry-corrected": "2"}, (
        f"delivered bodies and values {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
