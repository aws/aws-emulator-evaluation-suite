"""describe-cluster-after-delete-cluster-not-found-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-cluster-after-delete-cluster-not-found-rejected"
GROUP = "state-machine"
SERVICES = ["kafka"]

_SETTLE_WAIT_S = 2700
_GONE_WAIT_S = 1500
_GONE = ("NotFoundException", "The requested resource doesn’t exist.")


def _wait_budget(ctx, cap_s):
    """cap_s, shortened to what the runner still has left (a default when it reports none)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _refusal(call):
    """(code, message) of the ClientError call() raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _state_or_gone(msk, arn):
    """DescribeCluster's State, or "GONE" once it answers NotFoundException."""
    try:
        return msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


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


def _ensure_deleted(msk, arn):
    """Teardown: wait out CREATING, delete if still present, then wait until it is gone."""
    state = _wait_for(
        lambda: _state_or_gone(msk, arn),
        lambda s: s in ("ACTIVE", "FAILED", "DELETING", "GONE"),
        budget_s=_SETTLE_WAIT_S,
        what=f"cluster {arn} reaching a deletable state",
    )
    if state in ("ACTIVE", "FAILED"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait_for(
        lambda: _state_or_gone(msk, arn),
        lambda s: s == "GONE",
        budget_s=_GONE_WAIT_S,
        what=f"cluster {arn} disappearing",
    )


def _listed_arns(msk, name):
    """Cluster ARNs ListClustersV2 pages through for this exact name."""
    arns = []
    for page in msk.get_paginator("list_clusters_v2").paginate(ClusterNameFilter=name):
        arns.extend(c["ClusterArn"] for c in page["ClusterInfoList"] if c["ClusterName"] == name)
    return arns


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once DeleteCluster has run to completion, DescribeCluster on that ARN fails NotFoundException,
    a repeated DeleteCluster fails the same way, and the name no longer lists.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn.html
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    assert len(net.availability_zones) >= 2, (
        f"the network spans {len(net.availability_zones)} zone(s); two brokers need 2"
    )
    subnet_ids = [net.subnets[az] for az in net.availability_zones[:2]]
    name = ctx.unique_name("sim2real-mskgone-")

    arn = msk.create_cluster_v2(
        ClusterName=name,
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": subnet_ids,
                "SecurityGroups": [net.security_group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 4}},
            },
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _ensure_deleted(msk, a))
    arn_shape = rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/[0-9a-f][0-9a-z-]+"
    assert re.fullmatch(arn_shape, arn), (
        f"CreateClusterV2 returned an ARN of unexpected shape: {arn!r}"
    )

    settled = _wait_for(
        lambda: _state_or_gone(msk, arn),
        lambda s: s in ("ACTIVE", "FAILED", "GONE"),
        budget_s=_wait_budget(ctx, _SETTLE_WAIT_S),
        what=f"cluster {name} settling",
    )
    assert settled == "ACTIVE", f"cluster settled in {settled!r}, expected ACTIVE"

    # Positive control: the same read serves the live cluster.
    live = msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]
    assert live["ClusterArn"] == arn, "DescribeCluster on the live cluster returned another ARN"
    assert live["ClusterName"] == name, f"DescribeCluster ClusterName {live['ClusterName']!r}, expected {name!r}"
    assert live["State"] == "ACTIVE", f"DescribeCluster State {live['State']!r} on the settled cluster"

    deleted = msk.delete_cluster(ClusterArn=arn)
    assert deleted["ClusterArn"] == arn, "DeleteCluster answered with another cluster's ARN"

    _wait_for(
        lambda: _state_or_gone(msk, arn),
        lambda s: s == "GONE",
        budget_s=_wait_budget(ctx, _GONE_WAIT_S),
        what=f"cluster {name} disappearing after DeleteCluster",
    )
    got = _refusal(lambda: msk.describe_cluster(ClusterArn=arn))
    assert got == _GONE, f"DescribeCluster on the deleted cluster: expected {_GONE!r}, got {got!r}"

    # A mutation on the dead ARN is refused too, not accepted as a no-op.
    again = _refusal(lambda: msk.delete_cluster(ClusterArn=arn))
    assert again == _GONE, f"a second DeleteCluster: expected {_GONE!r}, got {again!r}"

    remaining = _wait_for(
        lambda: _listed_arns(msk, name),
        lambda arns: arn not in arns,
        budget_s=_wait_budget(ctx, 120),
        what=f"ListClustersV2 dropping cluster {name}",
    )
    assert remaining == [], f"ListClustersV2 still lists {len(remaining)} cluster(s) under the deleted name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
