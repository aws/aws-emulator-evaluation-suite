"""delete-topic-answers-arn-name-and-deleting-status."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-topic-answers-arn-name-and-deleting-status"
GROUP = "lifecycle"
SERVICES = ["kafka"]

_ABSENT = "The requested resource doesn\u2019t exist."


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


def _listed(msk, cluster_arn: str, prefix: str) -> set:
    """Every topic name ListTopics returns under prefix, across all pages."""
    names, token = set(), None
    for _ in range(30):
        kwargs = {"ClusterArn": cluster_arn, "TopicNameFilter": prefix}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_topics(**kwargs)
        names |= {t["TopicName"] for t in page.get("Topics", [])}
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListTopics was still paging after 30 pages")


def _refusal_of_describe(msk, cluster_arn: str, name: str) -> tuple:
    """(Code, Message) once DescribeTopic refuses the topic; ("served", Status) while it answers."""
    try:
        return "served", msk.describe_topic(ClusterArn=cluster_arn, TopicName=name)["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTopic answers the topic's TopicArn, TopicName and Status DELETING; the topic then turns
    unknown to DescribeTopic and leaves ListTopics while a sibling topic stays ACTIVE and listed.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/delete-topic-cli.html
    """
    msk = ctx.client("kafka")
    arn = _active_cluster(ctx, msk, "topic-delete")
    prefix = ctx.unique_name("sim2real-deltopic-")
    doomed, kept = f"{prefix}-doomed", f"{prefix}-kept"
    created = {}
    for name in (doomed, kept):
        created[name] = msk.create_topic(ClusterArn=arn, TopicName=name, PartitionCount=2,
                                         ReplicationFactor=2)["TopicArn"]
        ctx.on_cleanup(lambda n=name: _drop_topic(msk, arn, n))
    for name in (doomed, kept):
        status = _await(lambda n=name: _topic_status(msk, arn, n), lambda s: s != "CREATING",
                        limit_s=_spare(ctx, 300.0), what=f"topic {name} leaving CREATING")
        assert status == "ACTIVE", f"topic {name} settled in {status!r}"
    _await(lambda: _listed(msk, arn, prefix), lambda names: names == {doomed, kept},
           limit_s=_spare(ctx, 600.0), what="ListTopics naming both topics")

    answer = msk.delete_topic(ClusterArn=arn, TopicName=doomed)
    fields = {k: answer.get(k) for k in ("TopicArn", "TopicName", "Status")}
    assert fields["TopicArn"] == created[doomed], "DeleteTopic answered a TopicArn other than CreateTopic's"
    assert (fields["TopicName"], fields["Status"]) == (doomed, "DELETING"), (
        f"DeleteTopic answered TopicName/Status {fields['TopicName']!r}/{fields['Status']!r}"
    )

    gone = _await(lambda: _refusal_of_describe(msk, arn, doomed), lambda r: r[0] != "served",
                  limit_s=_spare(ctx, 600.0), what="DescribeTopic refusing the deleted topic")
    assert gone == ("NotFoundException", _ABSENT), f"DescribeTopic on the deleted topic answered {gone!r}"
    remaining = _await(lambda: _listed(msk, arn, prefix), lambda names: doomed not in names,
                       limit_s=_spare(ctx, 600.0), what="ListTopics dropping the deleted topic")
    assert remaining == {kept}, f"after the delete ListTopics names {sorted(remaining)!r}"
    sibling = _topic_status(msk, arn, kept)
    assert sibling == "ACTIVE", f"the sibling topic reads {sibling!r} after the other's delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
