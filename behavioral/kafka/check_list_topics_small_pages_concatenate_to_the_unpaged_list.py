"""list-topics-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-small-pages-concatenate-to-the-unpaged-list"
GROUP = "topics"
SERVICES = ["kafka"]

_TOPIC_COUNT = 5
_PAGE = 2


def _wait_budget(ctx, want_s: float, reserve_s: float) -> float:
    """A wait cap that leaves ``reserve_s`` of the runner's budget for teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(30.0, min(want_s, left - reserve_s))


def _until(read, ok, budget_s: float, label: str):
    """Read, and re-read with backoff from 2 s, until ``ok(value)``; raise when the budget ends."""
    stop = time.monotonic() + budget_s
    nap = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 30.0)


def _cluster_missing(kafka, arn: str) -> bool:
    try:
        kafka.describe_cluster_v2(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _drop_cluster(kafka, arn: str) -> None:
    """Delete the cluster once its create has settled, then wait until it no longer describes."""
    if _cluster_missing(kafka, arn):
        return
    _until(lambda: kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"],
           lambda s: s != "CREATING", 2400.0, "cluster create settled")
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _until(lambda: _cluster_missing(kafka, arn), bool, 1800.0, "cluster gone")


def _drop_topic(kafka, arn: str, topic: str) -> None:
    try:
        kafka.delete_topic(ClusterArn=arn, TopicName=topic)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _walk(kafka, arn: str, prefix: str, size: int) -> list[list[str]]:
    """Every page of ListTopics for ``prefix`` at page size ``size``, as lists of topic names."""
    pages, token = [], None
    for _ in range(25):
        req = {"ClusterArn": arn, "TopicNameFilter": prefix, "MaxResults": size}
        if token is not None:
            req["NextToken"] = token
        reply = kafka.list_topics(**req)
        pages.append([t["TopicName"] for t in reply["Topics"]])
        token = reply.get("NextToken")
        if token is None:
            return pages
        assert isinstance(token, str) and token, f"ListTopics issued NextToken {token!r}"
    raise AssertionError(f"ListTopics at MaxResults={size} kept returning NextToken after 25 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTopics paged two at a time returns pages of at most two whose concatenation is exactly
    the set the unpaged call returns for the same name prefix, with no topic on two pages.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/list-topics-cli.html
    """
    kafka = ctx.client("kafka")
    net = ctx.network()
    zones = sorted(net.availability_zones)[:2]
    assert len(zones) == 2, f"need subnets in two zones for two brokers, network has {zones!r}"

    name = ctx.unique_name("sim2real-msk-tpage-")
    arn = kafka.create_cluster_v2(
        ClusterName=name,
        Provisioned={
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.t3.small",
                "ClientSubnets": [net.subnets[z] for z in zones],
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 10}},
            },
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _drop_cluster(kafka, a))
    assert re.fullmatch(rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/[^/]+", arn), (
        f"CreateClusterV2 returned ClusterArn {arn!r}"
    )

    state = _until(lambda: kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"],
                   lambda s: s != "CREATING", _wait_budget(ctx, 2400.0, 1200.0), "cluster leaves CREATING")
    assert state == "ACTIVE", f"cluster settled in {state!r}, expected ACTIVE"

    prefix = ctx.unique_name("sim2real-pg-").lower()
    made = {f"{prefix}-t{i}" for i in range(_TOPIC_COUNT)}
    for topic in sorted(made):
        kafka.create_topic(ClusterArn=arn, TopicName=topic, PartitionCount=1, ReplicationFactor=2)
        ctx.on_cleanup(lambda t=topic: _drop_topic(kafka, arn, t))

    # The topic listing is refreshed periodically, so wait until every created topic is listed.
    whole = _until(lambda: _walk(kafka, arn, prefix, 100), lambda p: set(sum(p, [])) == made,
                   _wait_budget(ctx, 600.0, 1200.0), "all created topics listed unpaged")
    assert len(whole) == 1, f"{_TOPIC_COUNT} topics at MaxResults=100 came back on {len(whole)} pages"
    unpaged = whole[0]
    assert len(unpaged) == len(set(unpaged)), f"the unpaged list repeats a topic: {sorted(unpaged)!r}"

    pages = _walk(kafka, arn, prefix, _PAGE)
    oversized = [p for p in pages if len(p) > _PAGE]
    assert not oversized, f"pages over MaxResults={_PAGE}: {oversized!r}"
    joined = sum(pages, [])
    assert len(pages) >= -(-_TOPIC_COUNT // _PAGE), (
        f"{_TOPIC_COUNT} topics at MaxResults={_PAGE} came back on only {len(pages)} pages: {pages!r}"
    )
    assert len(joined) == len(set(joined)), f"a topic appears on two pages: {pages!r}"
    assert set(joined) == set(unpaged), (
        f"paged names {sorted(joined)!r} differ from unpaged names {sorted(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
