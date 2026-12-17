"""send-message-batch-entry-with-an-invalid-attribute-character-fails-alone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-entry-with-an-invalid-attribute-character-fails-alone-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PERMITTED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str, want: int) -> list[dict]:
    """Receive and delete until ``want`` messages arrived and one more poll comes back empty."""
    got: list[dict] = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if not batch and len(got) >= want:
            return got
        for m in batch:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    raise AssertionError(f"the queue did not settle in 40 s; received {len(got)} of {want}")


def _entry(ident: str, value: str) -> dict:
    return {
        "Id": ident, "MessageBody": f"batch-{ident}",
        "MessageAttributes": {"note": {"DataType": "String", "StringValue": value}},
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """In SendMessageBatch an entry whose String attribute holds a code point outside the XML
    character set fails alone as a sender fault naming the attribute and character, and only its
    siblings, whose values use the set's edge characters, are enqueued with those values intact.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-batchattr-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    kept = {"first": "low \x20 tab\t", "last": "high \ufffd\U00010000"}
    resp = sqs.send_message_batch(QueueUrl=url, Entries=[
        _entry("first", kept["first"]),
        _entry("broken", "nul\x00here"),
        _entry("last", kept["last"]),
    ])
    ok_ids = sorted(e["Id"] for e in resp.get("Successful", []))
    assert ok_ids == ["first", "last"], f"the valid entries should succeed; succeeded {ok_ids!r}"
    failed = [
        (f.get("Id"), f.get("SenderFault"), f.get("Code"), f.get("Message"))
        for f in resp.get("Failed", [])
    ]
    want = [(
        "broken", True, "InvalidParameterValue",
        "Message (user) attribute 'note' value contains invalid binary character '#x0'. You "
        f"must use only the following supported characters: {_PERMITTED}.",
    )]
    assert failed == want, f"expected the one failed entry {want!r}, got {failed!r}"

    delivered = _drain(sqs, url, 2)
    seen = {
        m["Body"]: m.get("MessageAttributes", {}).get("note", {}).get("StringValue")
        for m in delivered
    }
    assert seen == {"batch-first": kept["first"], "batch-last": kept["last"]}, (
        f"the queue should hold exactly the two valid entries with their values; got {seen!r}"
    )
    assert len(delivered) == 2, f"expected two deliveries, got {len(delivered)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
