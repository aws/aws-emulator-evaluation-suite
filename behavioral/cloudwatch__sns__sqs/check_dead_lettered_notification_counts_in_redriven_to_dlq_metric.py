"""dead-lettered-notification-counts-in-redriven-to-dlq-metric."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-lettered-notification-counts-in-redriven-to-dlq-metric"
GROUP = "metrics"
SERVICES = ['cloudwatch', 'sns', 'sqs']
#: A ceiling for the AWS/SNS series to reach the counts driven; never asserted as a latency.
_METRIC_BUDGET_S = 420.0


def _metric_deadline(ctx) -> float:
    """A monotonic deadline ``_METRIC_BUDGET_S`` from now, bounded by the runner's remaining time
    less 5 s so a poll fails with its own message."""
    left = ctx.time_left()
    budget = _METRIC_BUDGET_S if left is None else max(1.0, min(_METRIC_BUDGET_S, left - 5.0))
    return time.monotonic() + budget


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A notification for a subscription whose queue no longer exists lands in the subscription's
    dead-letter queue, and the topic's NumberOfNotificationsRedrivenToDlq sums to 1.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    cw = ctx.client("cloudwatch")
    topic = _create_topic(ctx, "sim2real-behav-sns-dlqm-")
    name = topic.split(":")[-1]
    dlq_url, dlq_arn = _create_queue(ctx, "sim2real-behav-sns-dlqm-dlq-", [topic])
    gone_url, gone_arn = _create_queue(ctx, "sim2real-behav-sns-dlqm-gone-", [topic])
    _subscribe(ctx, topic, gone_arn, {"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn})})
    sqs.delete_queue(QueueUrl=gone_url)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    marker = ctx.unique_name("sim2real-dl-")
    deadline = _metric_deadline(ctx)
    sns.publish(TopicArn=topic, Message=marker)
    while not (dead := _receive(ctx, dlq_url, lambda seen: bool(seen),
                                timeout_s=min(20.0, max(1.0, deadline - time.monotonic())))):
        assert time.monotonic() < deadline, "the undeliverable notification never reached the dead-letter queue"
        sns.publish(TopicArn=topic, Message=marker)
    assert json.loads(dead[0]["Body"]).get("Message") == marker, f"the dead-letter queue received {dead!r}"
    _await_sum(cw, "NumberOfNotificationsRedrivenToDlq", name, len(dead), since, deadline)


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


def _create_queue(ctx, prefix: str, topic_arns: list[str], *, fifo: bool = False,
                  attributes: dict | None = None) -> tuple[str, str]:
    """(url, arn) of a queue whose policy lets exactly ``topic_arns`` send to it."""
    sqs = ctx.client("sqs")
    attrs = dict(attributes or {})
    name = ctx.unique_name(prefix)
    if fifo:
        name += ".fifo"
        attrs["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arns}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, topic_arn: str, queue_arn: str, attributes: dict | None = None) -> str:
    """Subscribe the queue and register the unsubscribe; returns the subscription ARN."""
    sns = ctx.client("sns")
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes or {}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    return arn


def _receive(ctx, queue_url: str, want, *, timeout_s: float = 120.0) -> list[dict]:
    """Every message received (and deleted) until ``want(messages)`` holds or the time is up."""
    sqs = ctx.client("sqs")
    seen: list[dict] = []
    deadline = time.monotonic() + timeout_s
    while not want(seen) and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageAttributeNames=["All"], AttributeNames=["All"])
        for msg in resp.get("Messages", []):
            seen.append(msg)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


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
