"""create-topic-counts-below-one-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-counts-below-one-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
# The refusal CreateTopic gives a count below its documented minimum of 1.
_INVALID = "One or more of the parameters are not valid."


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, cap_s):
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(0.0, min(cap_s, left - 120))


def _poll(read, done, what, budget_s):
    """Re-read until ``done(value)``, backing off from 2 s to 30 s; raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _cluster_state(kafka, arn):
    try:
        return kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _delete_cluster(ctx, kafka, arn):
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _poll(lambda: _cluster_state(kafka, arn), lambda s: s == "GONE", "cluster deletion", 1200)


def _delete_topic(kafka, arn, name):
    try:
        kafka.delete_topic(ClusterArn=arn, TopicName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _topic_names(kafka, arn, prefix):
    pages = kafka.get_paginator("list_topics").paginate(ClusterArn=arn, TopicNameFilter=prefix)
    return sorted(t["TopicName"] for page in pages for t in page.get("Topics", []))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTopic refuses a partition count of 0 and a replication factor of 0 on a live cluster,
    creating nothing, while the same request with both counts at their floor of 1 creates the topic.
    """
    kafka = ctx.client("kafka")
    # The SDK would refuse a count below its modelled minimum before sending; the service is asked.
    raw = ctx.client("kafka", config=Config(parameter_validation=False))
    net = ctx.network()
    zones = net.availability_zones[:2]
    assert len(zones) == 2, f"the network spans {len(zones)} availability zone(s), need 2"

    created = kafka.create_cluster_v2(
        ClusterName=ctx.unique_name("sim2real-behav-msk-"),
        Tags={"sim2real": CHECK},
        Provisioned={
            "KafkaVersion": _KAFKA_VERSION,
            "NumberOfBrokerNodes": 2,
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.t3.small",
                "ClientSubnets": [net.subnets[z] for z in zones],
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
            },
        },
    )
    cluster_arn = created["ClusterArn"]
    ctx.on_cleanup(lambda arn=cluster_arn: _delete_cluster(ctx, kafka, arn))
    cluster_shape = (
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/"
        rf"{re.escape(created['ClusterName'])}/[0-9a-f-]{{36}}-\d+"
    )
    assert re.fullmatch(cluster_shape, cluster_arn), f"cluster ARN shape: {cluster_arn!r}"
    assert created["ClusterType"] == "PROVISIONED", f"cluster type {created['ClusterType']!r}"
    assert created["State"] in ("CREATING", "ACTIVE"), f"initial state {created['State']!r}"
    state = _poll(
        lambda: _cluster_state(kafka, cluster_arn),
        lambda s: s in ("ACTIVE", "FAILED"),
        "cluster ACTIVE",
        _budget(ctx, 2400),
    )
    assert state == "ACTIVE", f"cluster settled in {state!r}, not ACTIVE"

    prefix = ctx.unique_name("sim2real-behav-t-")
    zero_partitions = f"{prefix}-p0"
    zero_replicas = f"{prefix}-r0"
    floor = f"{prefix}-ok"

    got = _refusal(lambda: raw.create_topic(
        ClusterArn=cluster_arn, TopicName=zero_partitions, PartitionCount=0, ReplicationFactor=1
    ))
    want = ("BadRequestException", _INVALID)
    assert got == want, f"partition count 0: expected {want!r}, got {got!r}"

    got = _refusal(lambda: raw.create_topic(
        ClusterArn=cluster_arn, TopicName=zero_replicas, PartitionCount=1, ReplicationFactor=0
    ))
    want = ("BadRequestException", _INVALID)
    assert got == want, f"replication factor 0: expected {want!r}, got {got!r}"

    listed = _topic_names(kafka, cluster_arn, prefix)
    assert listed == [], f"refused CreateTopic calls left topics behind: {listed!r}"

    accepted = kafka.create_topic(
        ClusterArn=cluster_arn, TopicName=floor, PartitionCount=1, ReplicationFactor=1
    )
    ctx.on_cleanup(lambda name=floor: _delete_topic(kafka, cluster_arn, name))
    assert accepted["TopicName"] == floor, f"CreateTopic echoed name {accepted['TopicName']!r}"
    cluster_tail = cluster_arn.split(":cluster/", 1)[1]
    topic_shape = rf"{re.escape(cluster_arn.split(':cluster/', 1)[0])}:topic/{re.escape(cluster_tail)}/{re.escape(floor)}"
    assert re.fullmatch(topic_shape, accepted["TopicArn"]), f"topic ARN shape: {accepted['TopicArn']!r}"
    assert accepted["Status"] in ("CREATING", "ACTIVE"), f"CreateTopic status {accepted['Status']!r}"

    topic = _poll(
        lambda: kafka.describe_topic(ClusterArn=cluster_arn, TopicName=floor),
        lambda t: t.get("Status") == "ACTIVE",
        "topic ACTIVE",
        _budget(ctx, 300),
    )
    assert (topic["PartitionCount"], topic["ReplicationFactor"]) == (1, 1), (
        f"topic at the floor reads partitions/replicas "
        f"{(topic['PartitionCount'], topic['ReplicationFactor'])!r}, expected (1, 1)"
    )
    listed = _topic_names(kafka, cluster_arn, prefix)
    assert listed == [floor], f"topics under the run prefix: {listed!r}, expected only {floor!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
