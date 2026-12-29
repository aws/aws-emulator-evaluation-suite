"""receives-before-a-redrive-policy-count-toward-its-max-receive-count."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receives-before-a-redrive-policy-count-toward-its-max-receive-count"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_MAX_RECEIVES = 3
# Longer than the up to 60 seconds an attribute change takes to reach every SQS host, so the held
# delivery returns only once the redrive policy applies on every receive path.
_HOLD_S = 75
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    """A fresh tagged queue whose delete is registered at once; (url, arn), each checked."""
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _delete_and_confirm(ctx, sqs, url))
    assert url.endswith(f"/{name}"), f"CreateQueue returned URL {url!r}, not ending in /{name}"
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    pattern = rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(name)}"
    assert re.fullmatch(pattern, arn), f"the queue {name!r} reported QueueArn {arn!r}"
    return url, arn


def _delete_and_confirm(ctx, sqs, url: str) -> None:
    """Delete the queue, then poll until GetQueueAttributes reports it does not exist."""
    _teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE)()
    deadline = _deadline(ctx, 90.0)
    while time.monotonic() < deadline:
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"the deleted queue {url!r} still answered GetQueueAttributes")


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline of ``cap_s``, shortened to what the runner has left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _receive(sqs, url: str, visibility_s: int, most: int = 10) -> list[dict]:
    """One long-polled receive carrying each message's receive count and source queue."""
    return sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=most,
        WaitTimeSeconds=2,
        VisibilityTimeout=visibility_s,
        MessageSystemAttributeNames=["ApproximateReceiveCount", "DeadLetterQueueSourceArn"],
    ).get("Messages", [])


def _count(msg: dict) -> int:
    return int(msg["Attributes"]["ApproximateReceiveCount"])


def _policy_reads_back(ctx, sqs, url: str, want: dict) -> None:
    """Poll GetQueueAttributes until the source queue reports the redrive policy just set."""
    deadline = _deadline(ctx, 60.0)
    seen = None
    while time.monotonic() < deadline:
        raw = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"])[
            "Attributes"
        ].get("RedrivePolicy")
        seen = json.loads(raw) if raw else None
        if seen and seen.get("deadLetterTargetArn") == want["deadLetterTargetArn"] and int(
            seen.get("maxReceiveCount", -1)
        ) == want["maxReceiveCount"]:
            return
        time.sleep(2)
    raise AssertionError(f"the source queue's RedrivePolicy read {seen!r}, never {want!r}")


# timing:real-time — visibility: 75 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Receives made before a queue has a redrive policy count toward its maxReceiveCount: an
    already exhausted message moves to the dead-letter queue on its next receive and is never
    delivered again, while a message sent after the policy is delivered maxReceiveCount times first.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SetQueueAttributes.html
    """
    sqs = ctx.client("sqs")
    dlq_url, dlq_arn = _queue(ctx, sqs, "sim2real-sqs-late-dlq-")
    src_url, src_arn = _queue(ctx, sqs, "sim2real-sqs-late-src-")

    early_body = f"{CHECK} early"
    early_id = sqs.send_message(QueueUrl=src_url, MessageBody=early_body)["MessageId"]
    assert _UUID.fullmatch(early_id), f"SendMessage returned MessageId {early_id!r}"

    # No redrive policy yet: release each delivery at once until the message has been delivered
    # one time short of the limit, then hold the next delivery in flight.
    highest = 0
    deadline = _deadline(ctx, 60.0)
    attempts = 0
    while highest < _MAX_RECEIVES - 1 and attempts < 10 and time.monotonic() < deadline:
        attempts += 1
        # One message per call: a released message can come back within the same long poll.
        for msg in _receive(sqs, src_url, 0, most=1):
            assert msg["MessageId"] == early_id, f"the source held an unknown message {msg!r}"
            highest = max(highest, _count(msg))
    assert highest == _MAX_RECEIVES - 1, (
        f"before any redrive policy the message reached receive count {highest!r}, "
        f"expected {_MAX_RECEIVES - 1} after releasing each delivery"
    )
    held = _receive(sqs, src_url, _HOLD_S, most=1)
    assert [m["MessageId"] for m in held] == [early_id], (
        f"the receive that holds the message returned {held!r}"
    )
    held_count = _count(held[0])
    assert held_count == _MAX_RECEIVES, (
        f"the held delivery carried receive count {held_count!r}, expected {_MAX_RECEIVES}"
    )
    handle = held[0]["ReceiptHandle"]
    assert isinstance(handle, str) and handle, f"the held delivery carried handle {handle!r}"
    held_at = time.monotonic()

    policy = {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": _MAX_RECEIVES}
    sqs.set_queue_attributes(QueueUrl=src_url, Attributes={"RedrivePolicy": json.dumps(policy)})
    _policy_reads_back(ctx, sqs, src_url, policy)

    # Control: a message sent under the policy is delivered maxReceiveCount times, then moved.
    # It also shows the policy is in force on the receive path before the early message returns.
    late_body = f"{CHECK} late"
    late_id = sqs.send_message(QueueUrl=src_url, MessageBody=late_body)["MessageId"]
    assert _UUID.fullmatch(late_id) and late_id != early_id, (
        f"SendMessage returned MessageId {late_id!r} for the control"
    )
    late_counts: set[int] = set()
    late_moved = None
    deadline = _deadline(ctx, 120.0)
    attempts = 0
    while late_moved is None and attempts < 15 and time.monotonic() < deadline:
        attempts += 1
        late_counts.update(
            _count(m) for m in _receive(sqs, src_url, 0) if m["MessageId"] == late_id
        )
        for msg in _receive(sqs, dlq_url, 30):
            assert msg["MessageId"] == late_id, (
                f"the dead-letter queue held {msg['Body']!r} while the early message was in flight"
            )
            sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=msg["ReceiptHandle"])
            late_moved = msg
    assert late_moved is not None, (
        f"the message sent under the policy never reached the dead-letter queue; "
        f"its deliveries carried receive counts {sorted(late_counts)!r}"
    )
    assert late_moved["Body"] == late_body, f"the moved control body was {late_moved['Body']!r}"
    assert min(late_counts, default=None) == 1 and max(late_counts, default=0) >= _MAX_RECEIVES, (
        f"the control was moved after deliveries with receive counts {sorted(late_counts)!r}; "
        f"expected 1 through at least {_MAX_RECEIVES}"
    )

    # The held delivery's visibility timeout expires: its earlier receives already reach the
    # limit, so its next receive moves it to the dead-letter queue instead of delivering it.
    redelivered: list[dict] = []
    early_moved = None
    deadline = _deadline(ctx, _HOLD_S + 120.0)
    attempts = 0
    while early_moved is None and attempts < 80 and time.monotonic() < deadline:
        attempts += 1
        redelivered.extend(m for m in _receive(sqs, src_url, 0) if m["MessageId"] == early_id)
        for msg in _receive(sqs, dlq_url, 30):
            sqs.delete_message(QueueUrl=dlq_url, ReceiptHandle=msg["ReceiptHandle"])
            if msg["MessageId"] == early_id:
                early_moved = msg
    assert early_moved is not None, (
        f"the early message never reached the dead-letter queue; the source delivered "
        f"it {len(redelivered)} time(s) after its visibility timeout"
    )
    assert time.monotonic() - held_at >= _HOLD_S - 5, (
        "the held message reached the dead-letter queue before its visibility timeout expired"
    )
    assert redelivered == [], (
        f"the early message had already been received {_MAX_RECEIVES} times, yet the source "
        f"delivered it again with receive counts {[_count(m) for m in redelivered]!r}"
    )
    assert early_moved["Body"] == early_body, f"the moved body was {early_moved['Body']!r}"
    source = early_moved["Attributes"].get("DeadLetterQueueSourceArn")
    assert source == src_arn, (
        f"the moved message names source {source!r}, expected the source queue's own ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
