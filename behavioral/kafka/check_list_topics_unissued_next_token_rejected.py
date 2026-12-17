"""list-topics-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-unissued-next-token-rejected"
GROUP = "topics"
SERVICES = ["kafka"]

_FORGED_TOKEN = "sim2real-never-issued-by-list-topics"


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


def _gone(kafka, arn: str) -> bool:
    try:
        kafka.describe_cluster_v2(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _remove_cluster(kafka, arn: str) -> None:
    """Delete the cluster after its create settles and wait until DescribeClusterV2 no longer finds it."""
    if _gone(kafka, arn):
        return
    _until(lambda: kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"],
           lambda s: s != "CREATING", 2400.0, "cluster create settled")
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _until(lambda: _gone(kafka, arn), bool, 1800.0, "cluster deleted")


def _remove_topic(kafka, arn: str, topic: str) -> None:
    try:
        kafka.delete_topic(ClusterArn=arn, TopicName=topic)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was accepted, returning {len(reply.get('Topics', []))} topics")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTopics follows the NextToken it issued to the remaining topic, and refuses a token it
    never issued with BadRequestException instead of restarting or ending the listing.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/list-topics-cli.html
    """
    kafka = ctx.client("kafka")
    net = ctx.network()
    zones = sorted(net.availability_zones)[:2]
    assert len(zones) == 2, f"need subnets in two zones for two brokers, network has {zones!r}"

    name = ctx.unique_name("sim2real-msk-ttok-")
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
    ctx.on_cleanup(lambda a=arn: _remove_cluster(kafka, a))
    assert re.fullmatch(rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/[^/]+", arn), (
        f"CreateClusterV2 returned ClusterArn {arn!r}"
    )

    state = _until(lambda: kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"],
                   lambda s: s != "CREATING", _wait_budget(ctx, 2400.0, 1200.0), "cluster leaves CREATING")
    assert state == "ACTIVE", f"cluster settled in {state!r}, expected ACTIVE"

    prefix = ctx.unique_name("sim2real-tok-").lower()
    made = {f"{prefix}-a", f"{prefix}-b"}
    for topic in sorted(made):
        kafka.create_topic(ClusterArn=arn, TopicName=topic, PartitionCount=1, ReplicationFactor=2)
        ctx.on_cleanup(lambda t=topic: _remove_topic(kafka, arn, t))

    def _names(**extra) -> tuple[list[str], str | None]:
        reply = kafka.list_topics(ClusterArn=arn, TopicNameFilter=prefix, **extra)
        return [t["TopicName"] for t in reply["Topics"]], reply.get("NextToken")

    # The topic listing is refreshed periodically, so wait until both created topics are listed.
    _until(lambda: _names(MaxResults=100), lambda r: set(r[0]) == made and r[1] is None,
           _wait_budget(ctx, 600.0, 1200.0), "both topics listed")

    first, issued = _names(MaxResults=1)
    assert len(first) == 1, f"MaxResults=1 over two topics gave {first!r}"
    assert isinstance(issued, str) and issued, f"MaxResults=1 over two topics issued NextToken {issued!r}"
    rest, tail = _names(MaxResults=1, NextToken=issued)
    assert set(first + rest) == made and tail is None, (
        f"the issued token led from {first!r} to {rest!r} (more pages: {tail is not None}); expected the other topic"
    )

    got = _refusal(lambda: kafka.list_topics(ClusterArn=arn, TopicNameFilter=prefix, MaxResults=1,
                                             NextToken=_FORGED_TOKEN))
    assert got == ("BadRequestException", "One or more of the parameters are not valid."), (
        f"an unissued NextToken was answered {got!r}"
    )

    again, _ = _names(MaxResults=100)
    assert set(again) == made, f"after the refusal the listing holds {sorted(again)!r}, expected {sorted(made)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
