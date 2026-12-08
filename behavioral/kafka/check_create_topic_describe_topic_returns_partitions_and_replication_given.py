"""create-topic-describe-topic-returns-partitions-and-replication-given."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-describe-topic-returns-partitions-and-replication-given"
GROUP = "representation"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BROKER_TYPE = "kafka.m5.large"
_CLUSTER_WAIT_S = 2700
_GONE_WAIT_S = 1800
_TOPIC_WAIT_S = 300
_PARTITIONS = 3
_REPLICAS = 2


def _wait_budget(ctx, cap_s):
    """cap_s, shortened to what the runner still has left (a default when it reports none)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _wait_for(read, done, *, budget_s, what):
    """Read until done(value) holds, backing off from 2 s to 30 s; raise once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _cluster_state(msk, arn):
    """DescribeClusterV2's State, or "GONE" once it answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _drop_cluster(msk, arn):
    """Wait out CREATING (DeleteCluster refuses it), delete, then wait until the cluster is gone."""
    state = _wait_for(
        lambda: _cluster_state(msk, arn),
        lambda s: s in ("ACTIVE", "FAILED", "DELETING", "GONE"),
        budget_s=_CLUSTER_WAIT_S,
        what=f"cluster {arn} reaching a deletable state",
    )
    if state in ("ACTIVE", "FAILED"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait_for(
        lambda: _cluster_state(msk, arn),
        lambda s: s == "GONE",
        budget_s=_GONE_WAIT_S,
        what=f"cluster {arn} disappearing",
    )


def _drop_topic(msk, cluster_arn, topic, budget_s=180.0):
    """DeleteTopic; a topic still being created answers BadRequestException, so retry a few times."""
    for attempt in range(8):
        try:
            msk.delete_topic(ClusterArn=cluster_arn, TopicName=topic)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "BadRequestException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, budget_s / 8))


def _listed_topic(msk, cluster_arn, topic):
    """The ListTopics entry for exactly this topic name, or None while it is not listed."""
    for page in msk.get_paginator("list_topics").paginate(ClusterArn=cluster_arn, TopicNameFilter=topic):
        for item in page["Topics"]:
            if item["TopicName"] == topic:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTopic returns the TopicName, PartitionCount and ReplicationFactor CreateTopic was
    given, and ListTopics reports the same values for that topic.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics.html
    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics-topicname.html
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    assert len(net.availability_zones) >= 2, (
        f"the network spans {len(net.availability_zones)} zone(s); two brokers need 2"
    )
    subnet_ids = [net.subnets[az] for az in net.availability_zones[:2]]
    cluster_name = ctx.unique_name("sim2real-msktopic-")
    cluster_arn = msk.create_cluster_v2(
        ClusterName=cluster_name,
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": _BROKER_TYPE,
                "ClientSubnets": subnet_ids,
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 4}},
            },
            "KafkaVersion": _KAFKA_VERSION,
            "NumberOfBrokerNodes": 2,
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=cluster_arn: _drop_cluster(msk, a))
    cluster_shape = (
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster_name)}/[0-9a-f][0-9a-z-]+"
    )
    assert re.fullmatch(cluster_shape, cluster_arn), f"cluster ARN of unexpected shape: {cluster_arn!r}"

    settled = _wait_for(
        lambda: _cluster_state(msk, cluster_arn),
        lambda s: s in ("ACTIVE", "FAILED"),
        budget_s=_wait_budget(ctx, _CLUSTER_WAIT_S),
        what=f"cluster {cluster_name} settling",
    )
    assert settled == "ACTIVE", f"cluster settled in {settled!r}, expected ACTIVE"

    topic = ctx.unique_name("sim2real-echo-topic-")
    created = msk.create_topic(
        ClusterArn=cluster_arn, TopicName=topic, PartitionCount=_PARTITIONS, ReplicationFactor=_REPLICAS
    )
    ctx.on_cleanup(lambda t=topic: _drop_topic(msk, cluster_arn, t))
    topic_arn = created["TopicArn"]
    topic_shape = rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:topic/{re.escape(cluster_name)}/[0-9a-f][0-9a-z-]+/{re.escape(topic)}"
    assert re.fullmatch(topic_shape, topic_arn), f"CreateTopic returned a TopicArn of unexpected shape: {topic_arn!r}"
    assert created["TopicName"] == topic, f"CreateTopic echoed TopicName {created['TopicName']!r}"
    assert created["Status"] in ("CREATING", "ACTIVE"), f"CreateTopic Status {created['Status']!r}"

    # DescribeTopic reflects data refreshed about once a minute, so poll until it converges.
    described = _wait_for(
        lambda: msk.describe_topic(ClusterArn=cluster_arn, TopicName=topic),
        lambda d: d["Status"] == "ACTIVE"
        and d.get("PartitionCount") == _PARTITIONS
        and d.get("ReplicationFactor") == _REPLICAS,
        budget_s=_wait_budget(ctx, _TOPIC_WAIT_S),
        what=f"DescribeTopic on {topic} reporting the created shape",
    )
    assert described["TopicName"] == topic, f"DescribeTopic TopicName {described['TopicName']!r}, expected {topic!r}"
    assert described["TopicArn"] == topic_arn, "DescribeTopic returned a TopicArn other than CreateTopic's"
    assert described["PartitionCount"] == _PARTITIONS, f"DescribeTopic PartitionCount {described['PartitionCount']!r}"
    assert described["ReplicationFactor"] == _REPLICAS, (
        f"DescribeTopic ReplicationFactor {described['ReplicationFactor']!r}"
    )

    listed = _wait_for(
        lambda: _listed_topic(msk, cluster_arn, topic),
        lambda item: item is not None
        and item.get("PartitionCount") == _PARTITIONS
        and item.get("ReplicationFactor") == _REPLICAS,
        budget_s=_wait_budget(ctx, _TOPIC_WAIT_S),
        what=f"ListTopics reporting {topic} with the created shape",
    )
    assert listed["TopicArn"] == topic_arn, "ListTopics listed the topic under another TopicArn"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
