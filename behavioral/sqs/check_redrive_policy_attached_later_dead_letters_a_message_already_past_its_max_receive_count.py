"""redrive-policy-attached-later-dead-letters-a-message-already-past-its-max-receive-count."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-policy-attached-later-dead-letters-a-message-already-past-its-max-receive-count"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_TAGS = {"sim2real": CHECK}
_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_MAX_RECEIVE_COUNT = 10
_EARLY_RECEIVES = _MAX_RECEIVE_COUNT + 1


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _url_ok(ctx, url, name: str) -> str:
    """``url`` when it is the queue URL AWS documents for ``name`` in this account; raise otherwise."""
    assert isinstance(url, str) and re.fullmatch(
        rf"https?://[^/\s]+/{ctx.account}/{re.escape(name)}", url), (
        f"the queue URL for {name!r} has an unexpected form {url!r}")
    return url


def _arn_ok(ctx, arn, name: str) -> str:
    """``arn`` when it is the QueueArn of ``name`` in this run's Region and account; raise otherwise."""
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"the QueueArn for {name!r} has an unexpected form {arn!r}")
    return arn


def _id_ok(mid) -> str:
    """``mid`` when it is a MessageId: a non-empty token of at most 100 characters."""
    assert isinstance(mid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,100}", mid), (
        f"unexpected MessageId {mid!r}")
    return mid


def _receive_one(sqs, url, wait_s: int):
    """One receive that releases what it takes at once (visibility 0), so it can be taken again."""
    return sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=wait_s, VisibilityTimeout=0,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RedrivePolicy attached after a message was already received more times than its
    maxReceiveCount moves that message to the dead-letter queue on a later receive attempt,
    keeping its MessageId and body, and the source queue drains to empty.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-behav-latedlq-")
    dlq = sqs.create_queue(QueueName=f"{stem}-dlq", tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=dlq: sqs.delete_queue(QueueUrl=u), _GONE))
    _url_ok(ctx, dlq, f"{stem}-dlq")
    src = sqs.create_queue(QueueName=f"{stem}-src", tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=src: sqs.delete_queue(QueueUrl=u), _GONE))
    _url_ok(ctx, src, f"{stem}-src")
    dlq_arn = _arn_ok(ctx, sqs.get_queue_attributes(
        QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"], f"{stem}-dlq")

    body = f"received-before-redrive:{stem}"
    sent_id = _id_ok(sqs.send_message(QueueUrl=src, MessageBody=body)["MessageId"])

    counts: list[int] = []
    for _ in range(_EARLY_RECEIVES * 4):
        if len(counts) == _EARLY_RECEIVES:
            break
        for m in _receive_one(sqs, src, 5):
            assert m["MessageId"] == sent_id, f"the source held an unexpected message {m!r}"
            counts.append(int(m["Attributes"]["ApproximateReceiveCount"]))
    assert len(counts) == _EARLY_RECEIVES, f"only {len(counts)} early receives got the message"
    assert counts[-1] >= _EARLY_RECEIVES > _MAX_RECEIVE_COUNT, (
        f"before the redrive policy the receive counts were {counts!r}"
    )

    sqs.set_queue_attributes(QueueUrl=src, Attributes={"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": _MAX_RECEIVE_COUNT})})

    # Until the new policy reaches the reader that serves the message, a source receive may still
    # deliver it; each such delivery already carries a count past maxReceiveCount. A queue that
    # counted receives only from the attach point would deliver it maxReceiveCount more times
    # before moving it, so the post-attach deliveries stay below that. A long poll on the
    # dead-letter queue spaces the source receives out.
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    moved = []
    late: list[int] = []
    while not moved:
        for m in _receive_one(sqs, src, 1):
            assert m["MessageId"] == sent_id, f"the source held an unexpected message {m!r}"
            late.append(int(m["Attributes"]["ApproximateReceiveCount"]))
        assert all(c > _MAX_RECEIVE_COUNT for c in late), (
            f"after the redrive policy the source delivered receive counts {late!r}"
        )
        assert len(late) < _MAX_RECEIVE_COUNT, (
            f"the source delivered the message {len(late)} times after the redrive policy "
            f"(counts {late!r}) instead of moving it on its earlier receive history"
        )
        moved = sqs.receive_message(
            QueueUrl=dlq, MaxNumberOfMessages=1, WaitTimeSeconds=20,
            MessageSystemAttributeNames=["DeadLetterQueueSourceArn"],
        ).get("Messages", [])
        if not moved and time.monotonic() > deadline:
            raise AssertionError(f"the message was not dead-lettered within {cap:.0f}s")

    got = moved[0]
    src_arn = _arn_ok(ctx, sqs.get_queue_attributes(
        QueueUrl=src, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"], f"{stem}-src")
    assert (got["MessageId"], got["Body"]) == (sent_id, body), (
        f"the dead-letter queue holds {(got['MessageId'], got['Body'])!r}, "
        f"expected the source's message {(sent_id, body)!r}"
    )
    assert got["Attributes"].get("DeadLetterQueueSourceArn") == src_arn, (
        f"the moved message names source {got['Attributes'].get('DeadLetterQueueSourceArn')!r}"
    )
    sqs.delete_message(QueueUrl=dlq, ReceiptHandle=got["ReceiptHandle"])

    deadline = time.monotonic() + 60.0
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=src, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        left_over = (int(attrs["ApproximateNumberOfMessages"]),
                     int(attrs["ApproximateNumberOfMessagesNotVisible"]))
        if left_over == (0, 0):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the source still reports (visible, in flight) {left_over!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
