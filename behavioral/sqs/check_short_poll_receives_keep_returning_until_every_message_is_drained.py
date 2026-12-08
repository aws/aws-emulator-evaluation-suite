"""short-poll-receives-keep-returning-until-every-message-is-drained."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-poll-receives-keep-returning-until-every-message-is-drained"
GROUP = "receive"
SERVICES = ["sqs"]

_SENT = 12
_PER_RECEIVE = 4
_MAX_RECEIVES = 30


def _drop_queue(sqs, url: str):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return undo


def _depth(sqs, url: str) -> tuple:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (
        int(attrs["ApproximateNumberOfMessages"]),
        int(attrs["ApproximateNumberOfMessagesNotVisible"]),
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Short-poll receives return at most MaxNumberOfMessages each and only what was sent, and a
    consumer that keeps short-polling a queue of under 1,000 messages receives every one.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortpoll-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0", "VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    run_id = uuid.uuid4().hex[:10]
    bodies = [f"{run_id}-m{i:02d}" for i in range(_SENT)]
    for start in range(0, _SENT, 10):
        chunk = bodies[start : start + 10]
        resp = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[{"Id": f"e{start + j}", "MessageBody": b} for j, b in enumerate(chunk)],
        )
        assert not resp.get("Failed"), f"batch send refused entries: {resp.get('Failed')!r}"
        assert len(resp["Successful"]) == len(chunk), (
            f"batch send accepted {len(resp['Successful'])} of {len(chunk)} entries"
        )

    seen: set = set()
    for _ in range(_MAX_RECEIVES):
        if seen == set(bodies):
            break
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=_PER_RECEIVE, WaitTimeSeconds=0
        ).get("Messages", [])
        assert len(msgs) <= _PER_RECEIVE, (
            f"a receive capped at {_PER_RECEIVE} returned {len(msgs)} messages"
        )
        foreign = [m["Body"] for m in msgs if m["Body"] not in bodies]
        assert not foreign, f"a receive returned bodies that were never sent: {foreign!r}"
        if msgs:
            out = sqs.delete_message_batch(
                QueueUrl=url,
                Entries=[{"Id": f"d{i}", "ReceiptHandle": m["ReceiptHandle"]}
                         for i, m in enumerate(msgs)],
            )
            assert not out.get("Failed"), f"deleting received messages failed: {out['Failed']!r}"
            seen.update(m["Body"] for m in msgs)

    missing = sorted(set(bodies) - seen)
    assert not missing, (
        f"{len(missing)} of {_SENT} messages never came back over {_MAX_RECEIVES} short polls: "
        f"{missing!r}"
    )

    # The queue counters converge on empty once every message is deleted.
    deadline = time.monotonic() + 90
    while True:
        depth = _depth(sqs, url)
        if depth == (0, 0) or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert depth == (0, 0), (
        f"after deleting all {_SENT} messages the queue reports (visible, in flight) = {depth!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
