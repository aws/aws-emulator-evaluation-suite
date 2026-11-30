"""publish-batch-total-bounded-by-a-raised-topic-maximum-message-size-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-total-bounded-by-a-raised-topic-maximum-message-size-rejected"
GROUP = "message-size"
SERVICES = ["sns", "sqs"]

_TOPIC_MAX = 524288
_DEFAULT_MAX = 262144
_ID_SHAPE = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the batch should have been refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _padded(head: str, size: int) -> str:
    """An ASCII string of exactly ``size`` bytes beginning with ``head``."""
    return (head + "." * size)[:size]


def _wait_subscribed(sns, sub: str, budget_s: float = 60.0) -> None:
    """Poll until the queue subscription is no longer pending confirmation."""
    deadline = time.monotonic() + budget_s
    while True:
        pending = sns.get_subscription_attributes(
            SubscriptionArn=sub)["Attributes"].get("PendingConfirmation")
        if pending == "false":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the queue subscription stayed PendingConfirmation={pending!r}")
        time.sleep(1.0)


def _take(sqs, url: str) -> list[str]:
    """One long-poll receive; each body is deleted and returned."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(msg["Body"])
    return out


def _queued(sqs, url: str) -> dict[str, str | None]:
    """The queue's own count of messages waiting and messages received but not yet deleted."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    return {n: attrs.get(n) for n in names}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a topic whose MaximumMessageSize is 524288, PublishBatch accepts entries totalling
    exactly 524288 bytes (one above 256 KiB) and delivers each intact, and refuses 524289 bytes
    with BatchRequestTooLong while delivering none of that batch.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_PublishBatch.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-sns-bigbatch-")

    topic = sns.create_topic(
        Name=name,
        Attributes={"MaximumMessageSize": str(_TOPIC_MAX)},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    _wait_subscribed(sns, sub)

    # Three entries: 300000 bytes (above the default per-message cap) plus two that fill the topic cap.
    first = 300000
    rest = _TOPIC_MAX - first
    over = [_padded(f"{name}-x0-", first), _padded(f"{name}-x1-", rest // 2),
            _padded(f"{name}-x2-", rest - rest // 2 + 1)]
    fits = [_padded(f"{name}-k0-", first), _padded(f"{name}-k1-", rest // 2),
            _padded(f"{name}-k2-", rest - rest // 2)]
    totals = (sum(len(b.encode()) for b in fits), sum(len(b.encode()) for b in over))
    assert totals == (_TOPIC_MAX, _TOPIC_MAX + 1) and _TOPIC_MAX > _DEFAULT_MAX, (
        f"batch totals were {totals!r}"
    )

    got = _refused(lambda: sns.publish_batch(TopicArn=topic, PublishBatchRequestEntries=[
        {"Id": f"x{i}", "Message": b} for i, b in enumerate(over)]))
    assert got == ("BatchRequestTooLong",
                   "The length of all the messages put together is more than the limit."), (
        f"a batch totalling {_TOPIC_MAX + 1} bytes on a topic capped at {_TOPIC_MAX} must be "
        f"refused BatchRequestTooLong, got {got!r}"
    )

    resp = sns.publish_batch(TopicArn=topic, PublishBatchRequestEntries=[
        {"Id": f"k{i}", "Message": b} for i, b in enumerate(fits)])
    ok_ids = sorted(e["Id"] for e in resp.get("Successful", []))
    assert ok_ids == ["k0", "k1", "k2"] and resp.get("Failed", []) == [], (
        f"a batch totalling exactly {_TOPIC_MAX} bytes must succeed for every entry; Successful "
        f"ids {ok_ids!r}, Failed {resp.get('Failed')!r}"
    )
    shapes = [bool(_ID_SHAPE.match(e.get("MessageId", ""))) for e in resp["Successful"]]
    assert shapes == [True, True, True], (
        f"every accepted entry must carry a UUID-shaped MessageId; shape matches {shapes!r}"
    )

    wanted = set(fits)
    arrived: set[str] = set()
    strays: list[str] = []
    start = time.monotonic()
    while arrived != wanted:
        for body in _take(sqs, url):
            (arrived.add if body in wanted else strays.append)(body)
        if arrived != wanted and time.monotonic() - start > 120.0:
            raise AssertionError(
                f"{len(wanted - arrived)} of the accepted entries never arrived intact in 120s; "
                f"arrived sizes {sorted(len(b) for b in arrived)!r}"
            )
    latency = time.monotonic() - start
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        strays.extend(b for b in _take(sqs, url) if b not in wanted)
    refused_heads = [b[:len(name) + 4] for b in strays if b.startswith(f"{name}-x")]
    assert strays == [], (
        f"nothing of the refused batch may be delivered; within {window:.0f}s the queue got "
        f"{len(strays)} other bodies, {len(refused_heads)} from the refused batch"
    )
    counts = _queued(sqs, url)
    assert counts == {"ApproximateNumberOfMessages": "0",
                      "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"once the accepted entries are consumed the queue must hold nothing, so no duplicate "
        f"and no refused entry is waiting; it reports {counts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
