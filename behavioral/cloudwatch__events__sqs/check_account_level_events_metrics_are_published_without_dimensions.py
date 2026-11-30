"""account-level-events-metrics-are-published-without-dimensions."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-level-events-metrics-are-published-without-dimensions"
GROUP = "metric-emission"
SERVICES = ['cloudwatch', 'events', 'sqs']

#: 4x the ~1-minute EventBridge metric publication cadence.
_METRIC_BUDGET_S = 240.0
_DELIVERY_BUDGET_S = 120.0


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


def _queue(ctx, prefix: str) -> tuple[str, str]:
    """(url, arn) of a new queue that EventBridge in this account may send to."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})})
    return url, arn


def _receive(ctx, url: str, *, want: int, budget_s: float) -> list[str]:
    """Message bodies read from ``url`` until ``want`` arrived or ``budget_s`` ran out."""
    sqs = ctx.client("sqs")
    out: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(out) < want and time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            out.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _rule(ctx, events, pattern: dict) -> tuple[str, str]:
    """(name, arn) of a new default-bus rule; its cleanup removes its targets first."""
    name = ctx.unique_name("sim2real-behav-rule-")
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]

    def _delete() -> None:
        ids = [t["Id"] for t in events.list_targets_by_rule(Rule=name)["Targets"]]
        if ids:
            events.remove_targets(Rule=name, Ids=ids)
        events.delete_rule(Name=name)

    ctx.on_cleanup(_teardown(_delete, "ResourceNotFoundException"))
    return name, arn


def _metric_sum(cw, metric: str, dims: list[dict], since: datetime) -> float | None:
    """Sum of AWS/Events ``metric`` under exactly ``dims`` since ``since``; None when no datapoint."""
    dps = cw.get_metric_statistics(
        Namespace="AWS/Events", MetricName=metric, Dimensions=dims, StartTime=since,
        EndTime=datetime.now(timezone.utc) + timedelta(minutes=5), Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return float(sum(d["Sum"] for d in dps)) if dps else None


def _poll(probe, done, *, budget_s: float, interval_s: float, description: str):
    """``probe()`` until ``done(result)`` holds; raises naming the last result after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{description} not observed within {budget_s:.0f}s; last {last!r}")
        time.sleep(interval_s)


# timing:real-time — metric: 5 s https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html
@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:metrics", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """Invocations, TriggeredRules and SuccessfulInvocationAttempts are also published as the
    account-level series with no dimensions, which account-wide dashboards and alarms read.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html
    """

    events = ctx.client("events")
    cw = ctx.client("cloudwatch")
    since = datetime.now(timezone.utc) - timedelta(minutes=5)
    url, arn = _queue(ctx, "sim2real-behav-q-")
    source = ctx.unique_name("sim2real.metrics.")
    rule, _ = _rule(ctx, events, {"source": [source]})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    got: list[str] = []
    deadline = time.monotonic() + _DELIVERY_BUDGET_S
    while not got and time.monotonic() < deadline:
        sent = events.put_events(Entries=[{"Source": source, "DetailType": "sim2real-metrics",
                                           "Detail": json.dumps({"check": CHECK})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the entry: {sent['Entries']!r}"
        got = _receive(ctx, url, want=1, budget_s=20)
    assert got, f"no event from rule {rule} reached its queue within {_DELIVERY_BUDGET_S}s"
    published = len(got)
    by_rule = [{"Name": "RuleName", "Value": rule}]

    per_rule = _poll(lambda: _metric_sum(cw, "Invocations", by_rule, since), lambda v: (v or 0) >= published,
                     budget_s=_METRIC_BUDGET_S, interval_s=10,
                     description=f"AWS/Events Invocations for RuleName={rule}")
    assert per_rule >= published, (
        f"AWS/Events Invocations for RuleName={rule} summed {per_rule!r}; this check delivered "
        f"{published!r} event(s) through it"
    )
    for metric in ("Invocations", "TriggeredRules", "SuccessfulInvocationAttempts"):
        total = _poll(lambda m=metric: _metric_sum(cw, m, [], since), lambda v: (v or 0) >= published,
                      budget_s=_METRIC_BUDGET_S, interval_s=10,
                      description=f"the dimensionless AWS/Events {metric} series")
        assert total >= published, (
            f"the dimensionless AWS/Events {metric} summed {total!r}; this check published "
            f"{published!r} event(s) that reached its queue"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
