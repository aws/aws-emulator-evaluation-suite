"""send-message-list-valued-attribute-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-list-valued-attribute-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_CODE = "AWS.SimpleQueueService.UnsupportedOperation"
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


_SEND_MESSAGE = "Message attribute list values in SendMessage operation are not supported."
_BATCH_MESSAGE = "Message attribute list values in SendMessageBatch operation are not supported."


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _drain(sqs, url, expected: set[str], budget_s: float) -> set[str]:
    """Bodies read (and deleted) until every expected one arrived and the queue counts read 0."""
    seen: set[str] = set()
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1
        ).get("Messages", []):
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if expected <= seen:
            counts = sqs.get_queue_attributes(
                QueueUrl=url,
                AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
            )["Attributes"]
            if set(counts.values()) == {"0"}:
                return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s the queue had yielded {sorted(seen)!r}; expected {sorted(expected)!r} "
                "and empty counts"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message attribute carrying StringListValues or BinaryListValues is refused as unsupported,
    alone or beside a scalar value, and in a batch the whole request is refused; only the scalar
    forms are accepted and enqueued.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_MessageAttributeValue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-listattr-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "60"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{name}"), f"queue URL has an unexpected form: {url!r}"

    run_id = uuid.uuid4().hex[:8]
    refused = {
        "string-list": {"DataType": "String", "StringListValues": ["red", "blue"]},
        "string-list-beside-scalar": {
            "DataType": "String", "StringValue": "red", "StringListValues": ["blue"]
        },
        "binary-list": {"DataType": "Binary", "BinaryListValues": [b"\x01\x02"]},
        "binary-list-beside-scalar": {
            "DataType": "Binary", "BinaryValue": b"\x01", "BinaryListValues": [b"\x02"]
        },
    }
    for label, attr in refused.items():
        got = _refusal(
            lambda label=label, attr=attr: sqs.send_message(
                QueueUrl=url, MessageBody=f"{label}-{run_id}", MessageAttributes={"colour": attr}
            )
        )
        assert got == (_CODE, _SEND_MESSAGE), (
            f"SendMessage with a {label} attribute answered {got!r}, "
            f"expected {(_CODE, _SEND_MESSAGE)!r}"
        )

    batch_got = _refusal(
        lambda: sqs.send_message_batch(
            QueueUrl=url,
            Entries=[
                {"Id": "plain", "MessageBody": f"batch-plain-{run_id}"},
                {
                    "Id": "listed",
                    "MessageBody": f"batch-listed-{run_id}",
                    "MessageAttributes": {"colour": refused["string-list"]},
                },
            ],
        )
    )
    assert batch_got == (_CODE, _BATCH_MESSAGE), (
        f"SendMessageBatch with one list-valued entry answered {batch_got!r}, "
        f"expected {(_CODE, _BATCH_MESSAGE)!r}"
    )

    # The legal neighbours: each attribute with its scalar value alone.
    accepted = {
        f"string-scalar-{run_id}": {"DataType": "String", "StringValue": "red"},
        f"binary-scalar-{run_id}": {"DataType": "Binary", "BinaryValue": b"\x01\x02"},
    }
    for body, attr in accepted.items():
        sent = sqs.send_message(QueueUrl=url, MessageBody=body, MessageAttributes={"colour": attr})
        assert isinstance(sent.get("MessageId"), str) and sent["MessageId"], (
            f"SendMessage of {body!r} returned no MessageId: {sent!r}"
        )
    ok_batch = sqs.send_message_batch(
        QueueUrl=url, Entries=[{"Id": "plain", "MessageBody": f"batch-resent-{run_id}"}]
    )
    assert [e["Id"] for e in ok_batch.get("Successful", [])] == ["plain"] and not ok_batch.get("Failed"), (
        f"the batch without the list-valued entry must succeed whole: {ok_batch!r}"
    )

    want = set(accepted) | {f"batch-resent-{run_id}"}
    left = ctx.time_left()
    left = 300.0 if left is None else left
    seen = _drain(sqs, url, want, budget_s=max(20.0, min(120.0, left - 60)))
    assert seen == want, (
        f"the queue held {sorted(seen)!r}; only the accepted messages {sorted(want)!r} may be enqueued"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
