"""list-topics-next-token-walks-one-topic-per-page."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-next-token-walks-one-topic-per-page"
GROUP = "pagination"
SERVICES = ["kafka"]

_PARTITIONS = {"a": 1, "b": 2, "c": 3}


def _spare(ctx, wanted_s: float) -> float:
    """wanted_s, capped by what the runner budget still leaves after cleanup headroom."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0))


def _await(read, settled, *, limit_s: float, what: str):
    """read() until settled(value); reads at once, then backs off from 2 s up to 30 s."""
    stop = time.monotonic() + limit_s
    gap = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} not reached within {limit_s:.0f}s; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 2, 30.0)


def _cluster_state(msk, arn: str) -> str:
    """The cluster's State, or ABSENT once DescribeCluster answers NotFoundException."""
    try:
        return msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "ABSENT"
        raise


def _retire_cluster(msk, arn: str) -> None:
    """Wait out CREATING (DeleteCluster refuses it), delete, and wait until the cluster is gone."""
    state = _await(
        lambda: _cluster_state(msk, arn),
        lambda s: s not in ("CREATING", "UPDATING", "REBOOTING_BROKER"),
        limit_s=2400.0, what="the cluster settling before its delete",
    )
    if state not in ("ABSENT", "DELETING"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _await(lambda: _cluster_state(msk, arn), lambda s: s == "ABSENT", limit_s=1500.0,
           what="the cluster's delete")


def _cluster_request(ctx, label: str) -> dict:
    """A two-broker ZooKeeper-mode CreateCluster request on the run's shared network."""
    net = ctx.network()
    zones = list(net.availability_zones)[:2]
    assert len(zones) == 2, f"the shared network spans {len(zones)} zone(s); two brokers need 2"
    return {
        "ClusterName": ctx.unique_name(f"sim2real-{label}-"),
        "KafkaVersion": "3.9.x",
        "NumberOfBrokerNodes": 2,
        "BrokerNodeGroupInfo": {
            "InstanceType": "kafka.m5.large",
            "ClientSubnets": [net.subnets[z] for z in zones],
            "SecurityGroups": [net.security_group_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 10}},
        },
        "Tags": {"sim2real": CHECK},
    }

def _drop_topic(msk, cluster_arn: str, name: str) -> None:
    try:
        msk.delete_topic(ClusterArn=cluster_arn, TopicName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _topic_status(msk, cluster_arn: str, name: str) -> str:
    """The topic's Status, or ABSENT once DescribeTopic answers NotFoundException."""
    try:
        return msk.describe_topic(ClusterArn=cluster_arn, TopicName=name)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "ABSENT"
        raise


def _active_cluster(ctx, msk, label: str) -> str:
    """Create a cluster, register its teardown, and return its ARN once it is ACTIVE."""
    arn = msk.create_cluster(**_cluster_request(ctx, label))["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _retire_cluster(msk, a))
    state = _await(
        lambda: _cluster_state(msk, arn), lambda s: s in ("ACTIVE", "FAILED"),
        limit_s=_spare(ctx, 2400.0), what="the cluster becoming ACTIVE",
    )
    assert state == "ACTIVE", f"the cluster settled in {state!r}, expected ACTIVE"
    return arn


def _walk(msk, cluster_arn: str, prefix: str, size) -> list:
    """[(items, NextToken)] for each ListTopics page under prefix, following NextToken to the end."""
    pages, token = [], None
    for _ in range(30):
        kwargs = {"ClusterArn": cluster_arn, "TopicNameFilter": prefix}
        if size is not None:
            kwargs["MaxResults"] = size
        if token:
            kwargs["NextToken"] = token
        page = msk.list_topics(**kwargs)
        token = page.get("NextToken")
        pages.append((page.get("Topics", []), token))
        if not token:
            return pages
    raise AssertionError("ListTopics was still returning NextToken after 30 pages")


def _names(pages: list) -> list:
    return [t["TopicName"] for items, _ in pages for t in items]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTopics with MaxResults 1 returns at most one topic per page and a NextToken until the last
    page, and following it visits every topic once, the same items one unpaged call returns.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/list-topics-cli.html
    """
    msk = ctx.client("kafka")
    arn = _active_cluster(ctx, msk, "topic-pages")
    prefix = ctx.unique_name("sim2real-pages-")
    wanted = {f"{prefix}-{k}": n for k, n in _PARTITIONS.items()}
    for name, partitions in wanted.items():
        msk.create_topic(ClusterArn=arn, TopicName=name, PartitionCount=partitions, ReplicationFactor=2)
        ctx.on_cleanup(lambda n=name: _drop_topic(msk, arn, n))
    for name in wanted:
        status = _await(lambda n=name: _topic_status(msk, arn, n), lambda s: s != "CREATING",
                        limit_s=_spare(ctx, 300.0), what=f"topic {name} leaving CREATING")
        assert status == "ACTIVE", f"topic {name} settled in {status!r}"

    single = _await(
        lambda: _walk(msk, arn, prefix, 1), lambda p: sorted(_names(p)) == sorted(wanted),
        limit_s=_spare(ctx, 600.0), what="the MaxResults 1 walk naming all three topics",
    )
    sizes = [len(items) for items, _ in single]
    assert max(sizes) == 1, f"MaxResults 1 pages held {sizes!r} topics"
    assert [token is not None for _, token in single] == [True] * (len(single) - 1) + [False], (
        "only the last page of the walk should lack NextToken"
    )
    assert len(_names(single)) == len(wanted), f"the walk visited {_names(single)!r}"

    double = _walk(msk, arn, prefix, 2)
    assert max(len(items) for items, _ in double) <= 2, (
        f"MaxResults 2 pages held {[len(items) for items, _ in double]!r} topics"
    )
    assert sorted(_names(double)) == sorted(wanted), f"the MaxResults 2 walk visited {_names(double)!r}"

    whole = msk.list_topics(ClusterArn=arn, TopicNameFilter=prefix)
    assert "NextToken" not in whole, "an unpaged ListTopics of three topics still returned NextToken"
    unpaged = {t["TopicName"]: t for t in whole.get("Topics", [])}
    assert sorted(unpaged) == sorted(wanted), f"the unpaged call listed {sorted(unpaged)!r}"
    paged = {t["TopicName"]: t for items, _ in single for t in items}
    for name, partitions in wanted.items():
        assert unpaged[name]["PartitionCount"] == partitions, (
            f"{name} lists PartitionCount {unpaged[name]['PartitionCount']!r}, created with {partitions}"
        )
        assert paged[name]["TopicArn"] == unpaged[name]["TopicArn"], f"{name} pages a different TopicArn"
        assert paged[name]["PartitionCount"] == partitions, (
            f"{name} pages PartitionCount {paged[name]['PartitionCount']!r}, created with {partitions}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
