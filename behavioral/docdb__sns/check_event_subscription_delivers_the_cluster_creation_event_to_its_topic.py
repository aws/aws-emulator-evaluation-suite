"""event-subscription-delivers-the-cluster-creation-event-to-its-topic."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-subscription-delivers-the-cluster-creation-event-to-its-topic"
GROUP = "event-notifications"
SERVICES = ["docdb", "sns"]

_ENGINE_VERSION = "5.0.0"
_LABELS = [{"Key": "sim2real", "Value": CHECK}]
_CREATED = "DB cluster created as a new cluster"


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An active db-cluster event subscription publishes the creation event of a new cluster to its
    SNS topic: the message reports the cluster created, names it as Source ID and Source ARN with
    source type db-cluster, and carries the cluster's tags."""
    docdb = ctx.client("docdb")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    net = ctx.network()

    first_topic, first_queue = _topic_into_queue(ctx, sns, sqs, "a")

    sub_name = ctx.unique_name("sim2real-xsvc-evsub-").lower()
    docdb.create_event_subscription(
        SubscriptionName=sub_name,
        SnsTopicArn=first_topic,
        SourceType="db-cluster",
        Enabled=True,
        Tags=_LABELS,
    )
    ctx.on_cleanup(_skip_missing(
        lambda: docdb.delete_event_subscription(SubscriptionName=sub_name), "SubscriptionNotFound"))
    _until(ctx, lambda: docdb.describe_event_subscriptions(SubscriptionName=sub_name)["EventSubscriptionsList"][0],
           lambda e: e.get("Status") == "active", 600.0, f"subscription {sub_name} active")

    # The topic-to-queue fan-out is proven before any cluster event is awaited on it.
    marker = "wiring-" + secrets.token_hex(6)
    sns.publish(TopicArn=first_topic, Message=json.dumps({"Source ID": marker}))
    assert _notice(ctx, sqs, first_queue, marker) == {"Source ID": marker}, "the wiring marker came back altered"

    subnets = ctx.unique_name("sim2real-xsvc-evsubsn-").lower()
    docdb.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real docdb event notifications",
        SubnetIds=net.subnet_ids[:2],
        Tags=_LABELS,
    )
    ctx.on_cleanup(_skip_missing(
        lambda: docdb.delete_db_subnet_group(DBSubnetGroupName=subnets), "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-xsvc-evcl-").lower()
    docdb.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="docdb",
        EngineVersion=_ENGINE_VERSION,
        MasterUsername="eventowner",
        MasterUserPassword="Ev" + secrets.token_hex(14),
        DBSubnetGroupName=subnets,
        DeletionProtection=False,
        Tags=_LABELS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(None, docdb, cluster_id))
    _until(ctx, lambda: _cluster(docdb, cluster_id),
           lambda c: c is not None and c.get("Status") == "available", 1200.0, f"cluster {cluster_id} available")

    created = _notice(ctx, sqs, first_queue, cluster_id)
    assert created.get("Event Message") == _CREATED, f"the cluster's first event is not its creation: {created!r}"
    assert created.get("Source ID") == cluster_id, f"the event names another source: {created!r}"
    assert created.get("Event Source") == "db-cluster", f"the event's source type is not db-cluster: {created!r}"
    assert created.get("Source ARN", "").endswith(f":cluster:{cluster_id}"), (
        f"the event's Source ARN does not name cluster {cluster_id}: {created!r}"
    )
    assert created.get("Tags") == {"sim2real": CHECK}, f"the event does not carry the cluster's tags: {created!r}"

    _delete_cluster(ctx, docdb, cluster_id)
    assert _cluster(docdb, cluster_id) is None, f"cluster {cluster_id} still resolves after its delete"


def _limit(ctx, want: float) -> float:
    left = None if ctx is None else ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 10.0))


def _until(ctx, read, done, want_s: float, what: str):
    """Read with a backoff from 2 s until ``done``; ``ctx`` None bounds it by ``want_s`` alone."""
    span = _limit(ctx, want_s)
    stop = time.monotonic() + span
    gap = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached within {span:.0f}s; last read {got!r}")
        time.sleep(min(gap, max(0.0, stop - time.monotonic())))
        gap = min(30.0, gap * 1.5)


def _cluster(docdb, cluster_id):
    try:
        return docdb.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _skip_missing(fn, *gone: str):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _delete_cluster(ctx, docdb, cluster_id) -> None:
    for attempt in range(10):
        try:
            docdb.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or attempt == 9:
                raise
            time.sleep(min(60, 5 * 2 ** attempt))
    _until(ctx, lambda: _cluster(docdb, cluster_id), lambda c: c is None, 900.0, f"cluster {cluster_id} gone")


def _topic_into_queue(ctx, sns, sqs, label: str):
    """A topic the docdb event service may publish to, fanned out to a queue of this check."""
    topic_name = ctx.unique_name(f"sim2real-xsvc-evt{label}-")
    topic = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_skip_missing(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    topic_match = re.fullmatch(
        rf"arn:([^:]+):sns:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(topic_name)}", topic)
    assert topic_match, f"CreateTopic answered an ARN that does not name topic {topic_name}: {topic!r}"
    partition = topic_match.group(1)
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAccount", "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": ["sns:Publish", "sns:Subscribe", "sns:GetTopicAttributes",
                        "sns:SetTopicAttributes", "sns:DeleteTopic"], "Resource": topic},
            {"Sid": "DocdbEvents", "Effect": "Allow", "Principal": {"Service": "events.rds.amazonaws.com"},
             "Action": "sns:Publish", "Resource": topic,
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }))
    queue_name = ctx.unique_name(f"sim2real-xsvc-evq{label}-")
    queue = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_skip_missing(lambda q=queue: sqs.delete_queue(QueueUrl=q),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{re.escape(ctx.account)}/{re.escape(queue_name)}", queue), (
        f"CreateQueue answered a URL that does not name queue {queue_name}: {queue!r}"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{queue_name}", (
        f"GetQueueAttributes answered a QueueArn that does not name queue {queue_name}: {queue_arn!r}"
    )
    sqs.set_queue_attributes(QueueUrl=queue, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    link = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                         Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True)
    ctx.on_cleanup(_skip_missing(lambda s=link["SubscriptionArn"]: sns.unsubscribe(SubscriptionArn=s),
                                 "NotFound"))
    return topic, queue


def _notice(ctx, sqs, queue: str, cluster_id: str) -> dict:
    """The first notification in ``queue`` whose Source ID is ``cluster_id``; others are deleted."""
    others: list = []

    def receive():
        got = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=10,
                                  VisibilityTimeout=60).get("Messages", [])
        for msg in got:
            sqs.delete_message(QueueUrl=queue, ReceiptHandle=msg["ReceiptHandle"])
            try:
                body = json.loads(msg["Body"])
            except ValueError:
                others.append(msg["Body"][:300])
                continue
            if isinstance(body, dict) and body.get("Source ID") == cluster_id:
                return body
            others.append(msg["Body"][:300])
        return None

    try:
        return _until(ctx, receive, lambda hit: hit is not None, 900.0,
                      f"a notification for {cluster_id} in its queue")
    except AssertionError as exc:
        raise AssertionError(f"{exc}; {len(others)} other bodies seen: {others[:5]!r}") from None


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
