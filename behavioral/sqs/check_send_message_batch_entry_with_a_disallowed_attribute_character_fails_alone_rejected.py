"""send-message-batch-entry-with-a-disallowed-attribute-character-fails-alone-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-entry-with-a-disallowed-attribute-character-fails-alone-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_ATTR = "label"
_ALLOWED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _entry(entry_id: str, value: str) -> dict:
    return {
        "Id": entry_id,
        "MessageBody": f"body-{entry_id}",
        "MessageAttributes": {_ATTR: {"DataType": "String", "StringValue": value}},
    }


def _collect(sqs, url: str) -> list:
    """Messages handed out (and deleted) until two long polls in a row are empty after the first."""
    seen: list = []
    empty = 0
    for _ in range(12):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        if not got:
            empty += 1
            if empty == 2 and seen:
                return seen
            continue
        empty = 0
        for msg in got:
            seen.append(msg)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SendMessageBatch reports an entry whose String attribute value holds a code point outside
    the allowed set as a sender-fault failure of that entry alone; its siblings are enqueued with
    their attributes intact, and the refused entry never reaches the queue.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-batchattr-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    answer = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[_entry("first", "plain"), _entry("broken", "a\x02b"), _entry("last", "tab\there")],
    )
    ok_ids = sorted(e["Id"] for e in answer.get("Successful", []))
    assert ok_ids == ["first", "last"], f"successful entry ids were {ok_ids!r}"
    failed = [
        (e["Id"], e["Code"], e["SenderFault"], e["Message"]) for e in answer.get("Failed", [])
    ]
    want = [(
        "broken", "InvalidParameterValue", True,
        f"Message (user) attribute '{_ATTR}' value contains invalid binary character '#x2'. "
        f"You must use only the following supported characters: {_ALLOWED}.",
    )]
    assert failed == want, f"failed entries were {failed!r}, expected {want!r}"

    sent_digests = {
        f"body-{e['Id']}": e["MD5OfMessageAttributes"] for e in answer.get("Successful", [])
    }
    received = _collect(sqs, url)
    got = sorted(
        (
            m["Body"],
            sorted(m.get("MessageAttributes", {})),
            m["MessageAttributes"][_ATTR]["DataType"],
            m["MessageAttributes"][_ATTR]["StringValue"],
        )
        for m in received
    )
    assert got == [
        ("body-first", [_ATTR], "String", "plain"),
        ("body-last", [_ATTR], "String", "tab\there"),
    ], f"the queue handed out {got!r}; only the two accepted entries were enqueued"
    for msg in received:
        want_md5 = sent_digests[msg["Body"]]
        assert msg["MD5OfMessageAttributes"] == want_md5, (
            f"{msg['Body']!r} came back with attribute digest {msg['MD5OfMessageAttributes']!r}, "
            f"but its Successful entry reported {want_md5!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
