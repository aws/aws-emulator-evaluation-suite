"""message-move-task-returns-a-dead-lettered-message-with-its-typed-attributes-and-digest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-move-task-returns-a-dead-lettered-message-with-its-typed-attributes-and-digest"
GROUP = "dead-letter-redrive"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_BODY = "order 7 \u00e9\t\U0001f4e6"
_ATTRS = {
    "note": {"DataType": "String", "StringValue": "edge \ud7ff\ue000 \U00010000"},
    "doc": {"DataType": "String.json", "StringValue": '{"k": [1, 2]}'},
    "qty": {"DataType": "Number", "StringValue": "42"},
    "raw": {"DataType": "Binary", "BinaryValue": b"\x00\x7f\x80\xff"},
    "gz": {"DataType": "Binary.gz", "BinaryValue": b"\x1f\x8b\x08\x00"},
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner leaves this check, keeping room for teardown."""
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 45))


def _arn(sqs, url: str) -> str:
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]


def _typed(attrs: dict) -> dict:
    return {
        k: (v["DataType"], v.get("StringValue"), v.get("BinaryValue")) for k, v in attrs.items()
    }


def _visible_in(sqs, url: str) -> int:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"])


def _tasks(sqs, dlq_arn: str) -> list:
    return sqs.list_message_move_tasks(SourceArn=dlq_arn, MaxResults=10).get("Results", [])


def _settle_tasks(sqs, dlq_arn: str, budget_s: float) -> None:
    """Cancel a move task still running on ``dlq_arn`` and wait for it to stop."""
    deadline = time.monotonic() + budget_s
    while True:
        running = [t for t in _tasks(sqs, dlq_arn) if t["Status"] in ("RUNNING", "CANCELLING")]
        if not running:
            return
        for task in running:
            if task["Status"] == "RUNNING":
                sqs.cancel_message_move_task(TaskHandle=task["TaskHandle"])
        if time.monotonic() > deadline:
            raise AssertionError(f"move tasks still running at teardown: {running!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A message dead-lettered after its receive limit and moved back by a message move task
    arrives at its source queue with the same body, every typed and custom-typed attribute
    byte-exact, and the attribute digest the original send reported.
    """
    sqs = ctx.client("sqs")
    dlq_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvdlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), _GONE))
    dlq_arn = _arn(sqs, dlq_url)
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "1"})
    src_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-mvsrc-"),
        Attributes={"RedrivePolicy": redrive},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), _GONE))

    sent = sqs.send_message(QueueUrl=src_url, MessageBody=_BODY, MessageAttributes=_ATTRS)

    first = sqs.receive_message(
        QueueUrl=src_url, WaitTimeSeconds=10, VisibilityTimeout=1, MessageAttributeNames=["All"]
    ).get("Messages", [])
    assert [m["MessageId"] for m in first] == [sent["MessageId"]], (
        f"the first receive returned {first!r}, expected the one sent message"
    )

    # Once its one allowed receive has lapsed, the next receive attempt dead-letters it.
    deadline = time.monotonic() + _wait_s(ctx, 90)
    while _visible_in(sqs, dlq_url) == 0:
        again = sqs.receive_message(QueueUrl=src_url, WaitTimeSeconds=1).get("Messages", [])
        assert again == [], f"the source handed the message out past maxReceiveCount: {again!r}"
        assert time.monotonic() < deadline, "the message never reached the dead-letter queue"
        time.sleep(1)

    ctx.on_cleanup(lambda: _settle_tasks(sqs, dlq_arn, 60))
    sqs.start_message_move_task(SourceArn=dlq_arn)
    deadline = time.monotonic() + _wait_s(ctx, 150)
    while True:
        status = [t["Status"] for t in _tasks(sqs, dlq_arn)]
        if status and status[0] == "COMPLETED":
            break
        assert status and status[0] == "RUNNING", f"the move task ended as {status!r}"
        assert time.monotonic() < deadline, f"the move task was still {status!r} at its deadline"
        time.sleep(2)

    moved = sqs.receive_message(
        QueueUrl=src_url, WaitTimeSeconds=10, MessageAttributeNames=["All"]
    ).get("Messages", [])
    assert len(moved) == 1, f"the source queue returned {len(moved)} messages after the move"
    msg = moved[0]
    assert msg["Body"] == _BODY, f"the moved body read back as {msg['Body']!r}"
    assert _typed(msg["MessageAttributes"]) == _typed(_ATTRS), (
        f"the moved attributes read back as {_typed(msg['MessageAttributes'])!r}"
    )
    assert msg["MD5OfMessageAttributes"] == sent["MD5OfMessageAttributes"], (
        f"moved digest {msg['MD5OfMessageAttributes']!r} differs from the send digest "
        f"{sent['MD5OfMessageAttributes']!r}"
    )
    assert msg["MD5OfBody"] == sent["MD5OfMessageBody"], (
        f"moved body digest {msg['MD5OfBody']!r} differs from {sent['MD5OfMessageBody']!r}"
    )
    sqs.delete_message(QueueUrl=src_url, ReceiptHandle=msg["ReceiptHandle"])

    left = sqs.receive_message(QueueUrl=dlq_url, WaitTimeSeconds=2).get("Messages", [])
    assert left == [], f"the dead-letter queue still handed out {left!r} after the move"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
