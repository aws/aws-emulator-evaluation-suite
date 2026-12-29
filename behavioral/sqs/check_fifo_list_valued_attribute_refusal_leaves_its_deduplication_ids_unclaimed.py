"""fifo-list-valued-attribute-refusal-leaves-its-deduplication-ids-unclaimed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-list-valued-attribute-refusal-leaves-its-deduplication-ids-unclaimed"
GROUP = "fifo-deduplication"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_GROUP_ID = "ledger"
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_LISTED = {"region": {"DataType": "String", "StringValue": "north", "StringListValues": ["north"]}}
_SCALAR = {"region": {"DataType": "String", "StringValue": "north"}}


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


def _refused(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the send was expected to be refused but returned {answer!r}")


def _drain(sqs, url: str, want: int, deadline_s: float) -> list:
    """Bodies of the group in delivery order, deleting each, until ``want`` arrived and a poll is empty."""
    bodies: list = []
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120,
            MessageAttributeNames=["All"],
        ).get("Messages", [])
        for msg in got:
            assert msg.get("MessageAttributes") == {
                "region": {"StringValue": "north", "DataType": "String"}}, (
                f"{msg['Body']!r} arrived with attributes {msg.get('MessageAttributes')!r}")
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if not got and len(bodies) >= want:
            return bodies
    raise AssertionError(f"after {deadline_s}s the group had delivered only {bodies!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO send or batch refused with UnsupportedOperation for list-valued attributes claims none
    of its deduplication ids: the same ids sent again with scalar values are each enqueued once, in
    order, while an id an accepted send used stays deduplicated.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-fifolist-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert re.fullmatch(rf"https://\S+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, expected one ending /{ctx.account}/{name}")

    def send(body, dedup, attrs):
        return sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=_GROUP_ID,
                                MessageDeduplicationId=dedup, MessageAttributes=attrs)

    def entry(eid, body, dedup, attrs):
        return {"Id": eid, "MessageBody": body, "MessageGroupId": _GROUP_ID,
                "MessageDeduplicationId": dedup, "MessageAttributes": attrs}

    first = send("first accepted", "dedup-zero", _SCALAR)
    assert _UUID.fullmatch(first.get("MessageId", "")), (
        f"the first accepted send answered MessageId {first.get('MessageId')!r}, expected a UUID")
    send("repeat of an accepted id", "dedup-zero", _SCALAR)

    single = _refused(lambda: send("refused single", "dedup-one", _LISTED))
    assert single == ("AWS.SimpleQueueService.UnsupportedOperation",
                      "Message attribute list values in SendMessage operation are not supported."), (
        f"a FIFO SendMessage with StringListValues answered {single!r}")

    batch = _refused(lambda: sqs.send_message_batch(QueueUrl=url, Entries=[
        entry("scalar", "refused batch scalar", "dedup-two", _SCALAR),
        entry("listed", "refused batch listed", "dedup-three", _LISTED),
    ]))
    assert batch == ("AWS.SimpleQueueService.UnsupportedOperation",
                     "Message attribute list values in SendMessageBatch operation are not supported."), (
        f"a FIFO SendMessageBatch with one list-valued entry answered {batch!r}")

    retried = send("second accepted", "dedup-one", _SCALAR)
    assert _UUID.fullmatch(retried.get("MessageId", "")), (
        f"the scalar resend of the refused id answered MessageId {retried.get('MessageId')!r}, "
        f"expected a UUID")
    assert retried["MessageId"] != first["MessageId"], (
        "the scalar resend of the refused id was answered with the first message's MessageId")
    sent = sqs.send_message_batch(QueueUrl=url, Entries=[
        entry("scalar", "third accepted", "dedup-two", _SCALAR),
        entry("listed", "fourth accepted", "dedup-three", _SCALAR),
    ])
    assert sorted(e["Id"] for e in sent.get("Successful", [])) == ["listed", "scalar"], (
        f"the scalar resend of the refused batch answered {sent!r}")
    assert not sent.get("Failed"), f"the scalar resend of the refused batch failed {sent['Failed']!r}"

    bodies = _drain(sqs, url, 4, 90.0)
    assert bodies == ["first accepted", "second accepted", "third accepted", "fourth accepted"], (
        f"the group delivered {bodies!r}; each refused id resent once must arrive once, in send "
        f"order, and the repeat of the accepted id not at all")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
