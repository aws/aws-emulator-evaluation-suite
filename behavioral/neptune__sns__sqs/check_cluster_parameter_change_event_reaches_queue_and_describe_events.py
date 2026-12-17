"""cluster-parameter-change-event-reaches-queue-and-describe-events."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameter-change-event-reaches-queue-and-describe-events"
GROUP = "event-notifications"
SERVICES = ["neptune", "sns", "sqs"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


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


def _wait_for_note(sqs, url: str, wanted, budget_s: float = 180.0) -> dict:
    """Receive from ``url`` until an SNS envelope satisfying ``wanted`` arrives; others are dropped."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelope = json.loads(msg["Body"])
            if wanted(envelope):
                return envelope
    raise AssertionError(f"no matching notification reached the queue within {budget_s}s")


def _own_events(nep, source_id: str, **filters) -> list:
    pages = nep.get_paginator("describe_events").paginate(Duration=60, **filters)
    return [e for p in pages for e in p["Events"] if e.get("SourceIdentifier") == source_id]


def _poll_events(nep, source_id: str, budget_s: float = 120.0, **filters) -> list:
    """Poll DescribeEvents until an event of ``source_id`` is listed."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _own_events(nep, source_id, **filters)
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeEvents {filters!r} listed no event of the group")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Neptune cluster parameter change is published through the subscribed SNS topic to its
    queue as RDS-EVENT-0037, and DescribeEvents with no source type lists the same event.
    """
    nep = ctx.client("neptune")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-nepevt-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    group = f"{base}-cpg"
    nep.create_db_cluster_parameter_group(DBClusterParameterGroupName=group,
                                          DBParameterGroupFamily="neptune1.4",
                                          Description="sim2real event source", Tags=tags_)
    ctx.on_cleanup(_teardown(
        lambda: nep.delete_db_cluster_parameter_group(DBClusterParameterGroupName=group),
        "DBParameterGroupNotFound"))

    topic_arn = sns.create_topic(Name=base, Tags=tags_)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    partition = topic_arn.split(":")[1]

    url = sqs.create_queue(QueueName=base, tags={"sim2real": CHECK})["QueueUrl"]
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

    sub = f"{base}-es"
    ctx.on_cleanup(_teardown(lambda: nep.delete_event_subscription(SubscriptionName=sub),
                             "SubscriptionNotFound"))
    nep.create_event_subscription(SubscriptionName=sub, SnsTopicArn=topic_arn,
                                  SourceType="db-parameter-group", Enabled=True, Tags=tags_)

    hello = _wait_for_note(sqs, url, lambda e: e.get("Subject") == "RDS Notification Message")
    assert hello["Message"] == (
        "This is a message to notify that RDS will attempt to send you event notifications of "
        f"type db-parameter-group to the topic {topic_arn}."
    ), f"the subscription confirmation said {hello['Message']!r}"

    nep.modify_db_cluster_parameter_group(DBClusterParameterGroupName=group, Parameters=[{
        "ParameterName": "neptune_query_timeout", "ParameterValue": "61000",
        "ApplyMethod": "pending-reboot"}])
    text = "Updated parameter neptune_query_timeout to 61000 with apply method pending-reboot"

    def _ours(envelope: dict) -> bool:
        if envelope.get("Subject") != "AWS Neptune Notification Message":
            return False
        return json.loads(envelope["Message"]).get("Source ID") == group

    note = _wait_for_note(sqs, url, _ours)
    body = json.loads(note["Message"])
    assert note["TopicArn"] == topic_arn, f"the notification came from {note['TopicArn']!r}"
    assert (body["Event Source"], body["Event Message"]) == ("db-parameter-group", text), (
        f"the delivered event is {body!r}"
    )
    assert body["Source ARN"] == f"arn:{partition}:rds:{ctx.region}:{ctx.account}:pg:{group}", (
        f"the delivered event names source {body['Source ARN']!r}"
    )
    assert body["Event ID"].endswith("#RDS-EVENT-0037"), f"event id was {body['Event ID']!r}"

    listed = _poll_events(nep, group)
    assert [(e["SourceType"], e["Message"], e["EventCategories"]) for e in listed] == [
        ("db-parameter-group", text, ["configuration change"])
    ], f"DescribeEvents with no source type lists {listed!r}"
    typed = _poll_events(nep, group, SourceType="db-parameter-group", SourceIdentifier=group)
    assert [e["Message"] for e in typed] == [text], f"the typed read lists {typed!r}"
    # The same filtered read, differing only in SourceType: the event it lists under its own
    # type is withheld under another.
    by_type = {t: [e["Message"] for e in _own_events(nep, group, SourceType=t,
                                                      SourceIdentifier=group)]
               for t in ("db-parameter-group", "db-instance")}
    assert by_type == {"db-parameter-group": [text], "db-instance": []}, (
        f"reads of the group's events by source type list {by_type!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
