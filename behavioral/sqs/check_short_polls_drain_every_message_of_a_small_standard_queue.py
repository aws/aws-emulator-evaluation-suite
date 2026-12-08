"""short-polls-drain-every-message-of-a-small-standard-queue."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "short-polls-drain-every-message-of-a-small-standard-queue"
GROUP = "polling"
SERVICES = ["sqs"]

_COUNT = 15
_MISSING = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remaining(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, or less when the runner has less time left."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, cap_s if left is None else left - 5.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Successive short polls of a standard queue holding fewer than 1,000 messages hand back
    every message sent, each under the MessageId its send returned, until none is left visible.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-sdrain-"),
        # A long visibility timeout keeps every received message hidden for the whole drain.
        Attributes={"VisibilityTimeout": "600", "ReceiveMessageWaitTimeSeconds": "0"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _MISSING))

    run_id = uuid.uuid4().hex[:10]
    sent: dict[str, str] = {}
    for start in range(0, _COUNT, 10):
        entries = [
            {"Id": f"m{i}", "MessageBody": f"drain-{run_id}-{i:02d}"}
            for i in range(start, min(start + 10, _COUNT))
        ]
        resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)
        assert not resp.get("Failed"), f"SendMessageBatch refused entries: {resp.get('Failed')!r}"
        by_id = {e["Id"]: e["MessageBody"] for e in entries}
        for ok in resp["Successful"]:
            sent[by_id[ok["Id"]]] = ok["MessageId"]
    assert len(sent) == _COUNT, f"{len(sent)} sends succeeded, expected {_COUNT}"

    received: dict[str, str] = {}
    deadline = time.monotonic() + _remaining(ctx, 60)
    while len(received) < _COUNT and time.monotonic() < deadline:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=0
        ).get("Messages", [])
        for m in msgs:
            received[m["Body"]] = m["MessageId"]
        if not msgs:
            time.sleep(1)
    missing = sorted(set(sent) - set(received))
    assert not missing, (
        f"repeated short polls returned {len(received)} of {_COUNT} messages; never returned "
        f"{missing!r}"
    )
    assert set(received) == set(sent), (
        f"short polls returned bodies that were never sent: {sorted(set(received) - set(sent))!r}"
    )
    wrong_ids = sorted(b for b in sent if received[b] != sent[b])
    assert not wrong_ids, (
        f"{len(wrong_ids)} message(s) came back under a MessageId other than the one their send "
        f"returned: {wrong_ids!r}"
    )

    # Every message is now in flight: the queue's own counters say none is left to receive.
    want = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": str(_COUNT)}
    names = sorted(want)
    counts: dict = {}
    deadline = time.monotonic() + _remaining(ctx, 60)
    while time.monotonic() < deadline:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        if counts == want:
            break
        time.sleep(2)
    assert counts == want, f"queue counters after the drain were {counts!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
