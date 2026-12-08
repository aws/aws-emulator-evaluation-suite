"""list-topics-item-agrees-with-describe-topic."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-item-agrees-with-describe-topic"
GROUP = "consistency"
SERVICES = ["kafka"]

# Two topics with different shapes, so a listing that mixes up their fields cannot agree by chance.
_SHAPES = {"wide": (4, 2), "narrow": (1, 2)}
_AGREED = ("TopicArn", "TopicName", "PartitionCount", "ReplicationFactor")


def _left(ctx, default_s: float) -> float:
    """Seconds this check may still spend waiting, with a default where no runner budget is set."""
    left = ctx.time_left()
    return default_s if left is None else max(0.0, left - 120.0)


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call read() until done(result) holds, backing off from 2 s to 30 s between reads; raise
    naming the last result once budget_s is spent."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _state(msk, arn: str) -> str:
    """The cluster's State, or GONE once DescribeClusterV2 answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _remove_cluster(msk, arn: str) -> None:
    """DeleteCluster is refused while the cluster is still CREATING, so wait for it to settle first."""
    settled = _wait_for(
        lambda: _state(msk, arn), lambda s: s != "CREATING" and s != "UPDATING",
        budget_s=1500.0, what="the cluster settling before its delete",
    )
    if settled in ("ACTIVE", "FAILED"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise


def _remove_topic(msk, cluster_arn: str, name: str) -> None:
    try:
        msk.delete_topic(ClusterArn=cluster_arn, TopicName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _listed(msk, cluster_arn: str, prefix: str) -> dict:
    """Every ListTopics item whose name starts with prefix, keyed by name, across all pages."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"ClusterArn": cluster_arn, "TopicNameFilter": prefix, "MaxResults": 10}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_topics(**kwargs)
        for item in page.get("Topics", []):
            if item["TopicName"].startswith(prefix):
                found[item["TopicName"]] = item
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListTopics was still paging after 20 pages")


def _counts(view: dict) -> dict:
    """The compared fields without the ARN, which a failure message reports only by equality."""
    return {k: v for k, v in view.items() if k != "TopicArn"}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each topic of a cluster, the ListTopics item and DescribeTopic agree on TopicArn,
    TopicName, PartitionCount and ReplicationFactor, and both carry the counts the topic was created with.
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the network offers subnets in {len(zones)} zones; a cluster needs 2"

    cluster = ctx.unique_name("sim2real-topic-agree-")
    arn = msk.create_cluster_v2(
        ClusterName=cluster,
        Provisioned={
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": [net.subnets[z] for z in zones],
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 10}},
            },
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove_cluster(msk, a))
    assert re.match(
        rf"^arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster)}/[0-9a-f-]+-[0-9]+$", arn
    ), f"CreateClusterV2 returned a cluster ARN of unexpected form ({len(arn)} chars)"
    ready = _wait_for(
        lambda: _state(msk, arn), lambda s: s in ("ACTIVE", "FAILED"),
        budget_s=_left(ctx, 2400.0), what="the cluster becoming ACTIVE",
    )
    assert ready == "ACTIVE", f"the cluster settled in {ready}, expected ACTIVE"

    prefix = ctx.unique_name("sim2real-agree-")
    names = {}
    for label, (partitions, replicas) in _SHAPES.items():
        name = f"{prefix}-{label}"
        made = msk.create_topic(ClusterArn=arn, TopicName=name, PartitionCount=partitions, ReplicationFactor=replicas)
        ctx.on_cleanup(lambda n=name: _remove_topic(msk, arn, n))
        assert re.match(
            rf"^arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:topic/{re.escape(cluster)}/[^/]+/{re.escape(name)}$",
            made["TopicArn"],
        ), f"CreateTopic returned a topic ARN of unexpected form ({len(made['TopicArn'])} chars)"
        names[name] = (made["TopicArn"], partitions, replicas)

    described = {}
    for name in names:
        described[name] = _wait_for(
            lambda n=name: msk.describe_topic(ClusterArn=arn, TopicName=n),
            lambda d: d.get("Status") == "ACTIVE",
            budget_s=min(300.0, _left(ctx, 300.0)), what=f"topic {name} becoming ACTIVE",
        )
    listed = _wait_for(
        lambda: _listed(msk, arn, prefix), lambda found: set(found) == set(names),
        budget_s=min(300.0, _left(ctx, 300.0)), what="ListTopics naming both topics",
    )

    for name, (topic_arn, partitions, replicas) in names.items():
        item, full = listed[name], described[name]
        expected = {"TopicArn": topic_arn, "TopicName": name, "PartitionCount": partitions, "ReplicationFactor": replicas}
        from_list = {k: item.get(k) for k in _AGREED}
        from_describe = {k: full.get(k) for k in _AGREED}
        assert from_list == from_describe, (
            f"{name}: ListTopics item {_counts(from_list)} disagrees with DescribeTopic {_counts(from_describe)}; "
            f"TopicArn equal: {from_list.get('TopicArn') == from_describe.get('TopicArn')}"
        )
        assert from_describe == expected, (
            f"{name}: DescribeTopic reports PartitionCount={full.get('PartitionCount')} "
            f"ReplicationFactor={full.get('ReplicationFactor')}, created with {partitions}/{replicas}; "
            f"TopicArn equal to CreateTopic's: {full.get('TopicArn') == topic_arn}"
        )

    for name in names:
        msk.delete_topic(ClusterArn=arn, TopicName=name)
    _wait_for(
        lambda: _listed(msk, arn, prefix), lambda found: not found,
        budget_s=min(300.0, _left(ctx, 300.0)), what="ListTopics dropping both deleted topics",
    )
    _remove_cluster(msk, arn)
    gone = _wait_for(lambda: _state(msk, arn), lambda s: s == "GONE", budget_s=_left(ctx, 1200.0), what="the cluster's delete")
    assert gone == "GONE", f"the deleted cluster still reads {gone}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
