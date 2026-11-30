"""metrics-sqs-dlq-age-of-oldest-restarts-at-the-move."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-sqs-dlq-age-of-oldest-restarts-at-the-move"
GROUP = "metric-emission"
SERVICES = ['cloudwatch', 'sqs']

# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A message that waits 90 s in its source queue and is then dead-lettered shows in the
    dead-letter queue's ApproximateAgeOfOldestMessage with an age counted from the move, not from
    the original send."""
    sqs = ctx.client("sqs")
    cw = ctx.client("cloudwatch")
    dlq = _queue(ctx, sqs, "sim2real-cwsqs-dlq-")
    src = _queue(ctx, sqs, "sim2real-cwsqs-src-", {"RedrivePolicy": json.dumps(
        {"deadLetterTargetArn": dlq["arn"], "maxReceiveCount": 1})})
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    sent_at = datetime.now(timezone.utc)
    sqs.send_message(QueueUrl=src["url"], MessageBody="aging")
    time.sleep(90)  # the subject is the age accumulated before the move
    sqs.receive_message(QueueUrl=src["url"], VisibilityTimeout=0)
    _poll(ctx, lambda: sqs.receive_message(QueueUrl=src["url"], VisibilityTimeout=0).get("Messages", []),
          lambda m: not m, timeout_s=20, interval_s=1, description="the source no longer serves the message")
    _poll(ctx, lambda: sqs.get_queue_attributes(
              QueueUrl=dlq["url"], AttributeNames=["ApproximateNumberOfMessages"])["Attributes"][
              "ApproximateNumberOfMessages"],
          lambda d: d == "1", timeout_s=120, interval_s=5,
          description=f"the moved message lands in the DLQ {dlq['name']}")
    moved_at = datetime.now(timezone.utc)

    after = lambda s: {ts: v for ts, v in s.items() if ts >= moved_at + timedelta(seconds=60)}

    def latest_follows_move(s):
        pts = after(s)
        if not pts:
            return False
        ts, age = sorted(pts.items())[-1]
        since_move = (ts + timedelta(seconds=60) - moved_at).total_seconds()
        return age <= since_move + 5

    series = _poll(ctx, lambda: _series(cw, dlq["name"], "ApproximateAgeOfOldestMessage", start),
                   latest_follows_move, timeout_s=900, interval_s=20,
                   description=f"ApproximateAgeOfOldestMessage for {dlq['name']} settles on the age since the move")
    ts, age = sorted(after(series).items())[-1]
    since_send = (ts + timedelta(seconds=60) - sent_at).total_seconds()
    since_move = (ts + timedelta(seconds=60) - moved_at).total_seconds()
    assert age <= since_move + 5, (
        f"the DLQ reported age {age}s at {ts.isoformat()}: at most {since_move:.0f}s have passed since "
        f"the move but {since_send:.0f}s since the original send; the DLQ age restarts at the move")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, timeout_s, interval_s, description):
    """Poll probe() until predicate(result) holds; raise TimeoutError at the capped deadline."""
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{description} not met within {timeout_s:.0f}s; last saw {last!r}")
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, prefix: str, attrs: dict | None = None, fifo: bool = False) -> dict:
    """Create a queue (teardown registered) and return its name, url and arn."""
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attributes = dict(attrs or {})
    if fifo:
        attributes["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real-check": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"name": name, "url": url, "arn": arn}


_NS = "AWS/SQS"


def _series(cw, queue: str, metric: str, start: datetime, stat: str = "Maximum") -> dict:
    dps = cw.get_metric_statistics(
        Namespace=_NS, MetricName=metric, Dimensions=[{"Name": "QueueName", "Value": queue}],
        StartTime=start, EndTime=datetime.now(timezone.utc) + timedelta(minutes=5),
        Period=60, Statistics=[stat],
    )["Datapoints"]
    return {d["Timestamp"]: float(d[stat]) for d in dps}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
