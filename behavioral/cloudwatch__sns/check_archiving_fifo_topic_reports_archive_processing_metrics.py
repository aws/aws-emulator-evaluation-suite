"""archiving-fifo-topic-reports-archive-processing-metrics."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archiving-fifo-topic-reports-archive-processing-metrics"
GROUP = "metrics"
SERVICES = ['cloudwatch', 'sns']
#: A ceiling for the AWS/SNS series to reach the counts driven; never asserted as a latency.
_METRIC_BUDGET_S = 420.0


def _metric_deadline(ctx) -> float:
    """A monotonic deadline ``_METRIC_BUDGET_S`` from now, bounded by the runner's remaining time
    less 5 s so a poll fails with its own message."""
    left = ctx.time_left()
    budget = _METRIC_BUDGET_S if left is None else max(1.0, min(_METRIC_BUDGET_S, left - 5.0))
    return time.monotonic() + budget


@tags("axis:happy-path", "cap:c1", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A FIFO topic with an ArchivePolicy counts the three messages it archives in
    NumberOfMessagesArchiveProcessing, beside NumberOfMessagesPublished.
    """
    sns = ctx.client("sns")
    cw = ctx.client("cloudwatch")
    topic = _create_topic(ctx, "sim2real-behav-sns-archm-", fifo=True,
                          attributes={"ArchivePolicy": json.dumps({"MessageRetentionPeriod": "1"})})
    name = topic.split(":")[-1]
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    deadline = _metric_deadline(ctx)
    for i in range(3):
        sns.publish(TopicArn=topic, Message=f"archived-{i}", MessageGroupId="g", MessageDeduplicationId=f"d{i}")

    _await_sum(cw, "NumberOfMessagesPublished", name, 3, since, deadline)
    while True:
        got = sum(d["Sum"] for d in _datapoints(cw, "NumberOfMessagesArchiveProcessing", name, "Sum", since))
        if got >= 3 or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert got == 3, f"NumberOfMessagesArchiveProcessing summed to {got!r} for three archived publishes"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_topic(ctx, prefix: str, *, fifo: bool = False, attributes: dict | None = None) -> str:
    """Create a tagged topic and register its delete (an archive policy is cleared first)."""
    sns = ctx.client("sns")
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attrs = dict(attributes or {})
    if fifo:
        attrs["FifoTopic"] = "true"
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]

    def _delete(a=arn) -> None:
        if "ArchivePolicy" in attrs:
            _teardown(lambda: sns.set_topic_attributes(
                TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)
    return arn


def _datapoints(cw, metric: str, topic_name: str, stat: str, since) -> list[dict]:
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
    return cw.get_metric_statistics(
        Namespace="AWS/SNS", MetricName=metric,
        Dimensions=[{"Name": "TopicName", "Value": topic_name}],
        StartTime=since, EndTime=end, Period=60, Statistics=[stat])["Datapoints"]


def _await_sum(cw, metric: str, topic_name: str, total: float, since, deadline: float) -> None:
    """Poll until ``metric`` (TopicName) sums to ``total``; raises if it has not by ``deadline``."""
    while True:
        got = sum(d["Sum"] for d in _datapoints(cw, metric, topic_name, "Sum", since))
        if got >= total:
            return
        assert time.monotonic() < deadline, f"{metric} summed to {got} after {_METRIC_BUDGET_S}s, expected {total}"
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
