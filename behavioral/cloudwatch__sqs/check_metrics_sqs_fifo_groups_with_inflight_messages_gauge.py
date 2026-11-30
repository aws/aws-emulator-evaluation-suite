"""metrics-sqs-fifo-groups-with-inflight-messages-gauge."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metrics-sqs-fifo-groups-with-inflight-messages-gauge"
GROUP = "metric-emission"
SERVICES = ['cloudwatch', 'sqs']

# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_concepts.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:metrics", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With messages from two message groups held in flight, a FIFO queue publishes
    ApproximateNumberOfGroupsWithInflightMessages reading 2."""
    sqs = ctx.client("sqs")
    cw = ctx.client("cloudwatch")
    q = _queue(ctx, sqs, "sim2real-cwsqs-grp-", {"VisibilityTimeout": "900"}, fifo=True)
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    for g in ("alpha", "beta"):
        sqs.send_message(QueueUrl=q["url"], MessageBody=g, MessageGroupId=g, MessageDeduplicationId=g)
    held: set[str] = set()
    _poll(ctx, lambda: held.update(m["Body"] for m in sqs.receive_message(
        QueueUrl=q["url"], MaxNumberOfMessages=10).get("Messages", [])) or held,
        lambda h: h == {"alpha", "beta"}, timeout_s=30, interval_s=1,
        description="both groups' heads received and held in flight")

    got = _poll(ctx, lambda: _series(cw, q["name"], "ApproximateNumberOfGroupsWithInflightMessages", start),
                lambda s: any(v == 2.0 for v in s.values()), timeout_s=900, interval_s=20,
                description=f"ApproximateNumberOfGroupsWithInflightMessages=2 for {q['name']}")
    assert 2.0 in got.values(), f"series {got!r}"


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
