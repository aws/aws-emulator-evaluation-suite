"""describe-cluster-reports-zookeeper-connect-string-only-once-active."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-cluster-reports-zookeeper-connect-string-only-once-active"
GROUP = "lifecycle"
SERVICES = ["kafka"]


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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCluster on an ACTIVE ZooKeeper-mode cluster carries ZookeeperConnectString as a stable
    list of distinct host:port endpoints on one port; no read of the cluster in any other state carries it.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/metadata-management.html
    """
    msk = ctx.client("kafka")
    arn = msk.create_cluster(**_cluster_request(ctx, "zk-string"))["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _retire_cluster(msk, a))
    reads: list = []

    def read() -> dict:
        info = msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]
        reads.append(info)
        return info

    final = _await(read, lambda i: i["State"] in ("ACTIVE", "FAILED"), limit_s=_spare(ctx, 2400.0),
                   what="the cluster becoming ACTIVE")
    assert final["State"] == "ACTIVE", f"the cluster settled in {final['State']!r}, expected ACTIVE"
    early = [i["State"] for i in reads if i["State"] != "ACTIVE" and "ZookeeperConnectString" in i]
    assert early == [], f"DescribeCluster carried ZookeeperConnectString while in states {early!r}"

    connect = final.get("ZookeeperConnectString")
    assert isinstance(connect, str) and connect, f"the ACTIVE cluster's ZookeeperConnectString is {connect!r}"
    endpoints = [e.rpartition(":") for e in connect.split(",")]
    malformed = [i for i, (host, sep, port) in enumerate(endpoints) if not (host and sep and port.isdigit())]
    assert malformed == [], f"entries {malformed!r} of {len(endpoints)} are not host:port"
    hosts = [host for host, _, _ in endpoints]
    assert len(set(hosts)) == len(hosts), f"{len(hosts)} endpoints name only {len(set(hosts))} distinct hosts"
    ports = {port for _, _, port in endpoints}
    assert len(ports) == 1, f"the endpoints listen on {len(ports)} different ports: {sorted(ports)!r}"
    again = msk.describe_cluster(ClusterArn=arn)["ClusterInfo"].get("ZookeeperConnectString")
    assert again == connect, "a second ACTIVE read reports a different ZookeeperConnectString"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
