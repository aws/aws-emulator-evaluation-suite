"""disabled-event-subscription-withholds-events-until-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-event-subscription-withholds-events-until-enabled"
GROUP = "event-notifications"
SERVICES = ["neptune", "sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_PARAM = "neptune_query_timeout"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _events_for(sqs, url: str, group: str) -> list:
    """One receive round: the event messages about ``group``; everything read is deleted."""
    found = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        envelope = json.loads(msg["Body"])
        if envelope.get("Subject") != "AWS Neptune Notification Message":
            continue
        body = json.loads(envelope["Message"])
        if body.get("Source ID") == group:
            found.append(body["Event Message"])
    return found


def _latency(observe, budget_s: float = 180.0):
    """``(seconds, result)`` until ``observe()`` first returns something non-empty."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"an enabled subscription delivered nothing in {budget_s}s")
        time.sleep(1)


def _absent_for(observe, latency_s: float, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _wired_queue(ctx, sns, sqs, name: str) -> tuple[str, str]:
    """A topic delivering to its own queue; returns (topic ARN, queue URL)."""
    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "topic", "Effect": "Allow",
                       "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    link = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=link), "NotFound"))
    return topic_arn, url


def _set(nep, group: str, value: str) -> str:
    nep.modify_db_cluster_parameter_group(DBClusterParameterGroupName=group, Parameters=[{
        "ParameterName": _PARAM, "ParameterValue": value, "ApplyMethod": "pending-reboot"}])
    return f"Updated parameter {_PARAM} to {value} with apply method pending-reboot"


@tags("axis:negative-delivery", "cap:c1", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A disabled Neptune event subscription sends nothing to its topic while an enabled twin
    delivers the same event, and once enabled it delivers the next event and never the withheld one.
    """
    nep = ctx.client("neptune")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-nepoff-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    group = f"{base}-cpg"
    nep.create_db_cluster_parameter_group(DBClusterParameterGroupName=group,
                                          DBParameterGroupFamily="neptune1.4",
                                          Description="sim2real event source", Tags=tags_)
    ctx.on_cleanup(_teardown(
        lambda: nep.delete_db_cluster_parameter_group(DBClusterParameterGroupName=group),
        "DBParameterGroupNotFound"))

    on_topic, on_url = _wired_queue(ctx, sns, sqs, f"{base}-on")
    off_topic, off_url = _wired_queue(ctx, sns, sqs, f"{base}-off")
    subs = {}
    for label, topic, enabled in (("on", on_topic, True), ("off", off_topic, False)):
        name = f"{base}-{label}-es"
        ctx.on_cleanup(_teardown(lambda n=name: nep.delete_event_subscription(SubscriptionName=n),
                                 "SubscriptionNotFound"))
        made = nep.create_event_subscription(SubscriptionName=name, SnsTopicArn=topic,
                                             SourceType="db-parameter-group", Enabled=enabled,
                                             Tags=tags_)["EventSubscription"]
        assert made["Enabled"] is enabled, f"the {label} subscription was created as {made!r}"
        subs[label] = name

    withheld = _set(nep, group, "62000")
    latency, delivered = _latency(lambda: _events_for(sqs, on_url, group))
    assert delivered == [withheld], f"the enabled subscription delivered {delivered!r}"
    leaked = _absent_for(lambda: _events_for(sqs, off_url, group), latency)
    assert leaked == [], f"the disabled subscription delivered {leaked!r}"

    state = nep.describe_event_subscriptions(SubscriptionName=subs["off"])
    assert [s["Enabled"] for s in state["EventSubscriptionsList"]] == [False], (
        f"the disabled subscription reads back as {state['EventSubscriptionsList']!r}"
    )
    nep.modify_event_subscription(SubscriptionName=subs["off"], Enabled=True)
    state = nep.describe_event_subscriptions(SubscriptionName=subs["off"])
    assert [s["Enabled"] for s in state["EventSubscriptionsList"]] == [True], (
        f"the enabled subscription reads back as {state['EventSubscriptionsList']!r}"
    )

    released = _set(nep, group, "63000")
    _, twin = _latency(lambda: _events_for(sqs, on_url, group))
    assert twin == [released], f"after the second change the enabled twin delivered {twin!r}"
    _, late = _latency(lambda: _events_for(sqs, off_url, group))
    late += _absent_for(lambda: _events_for(sqs, off_url, group), latency)
    assert late == [released], (
        f"once enabled, the subscription delivered {late!r}; only the change made after "
        f"enabling ({released!r}) may arrive, never the withheld {withheld!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
