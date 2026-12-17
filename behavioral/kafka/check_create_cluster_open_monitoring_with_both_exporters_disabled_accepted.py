"""create-cluster-open-monitoring-with-both-exporters-disabled-accepted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-open-monitoring-with-both-exporters-disabled-accepted"
GROUP = "monitoring"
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


def _exporters(holder: dict) -> dict:
    prometheus = (holder.get("OpenMonitoring") or {}).get("Prometheus") or {}
    return {
        "jmx": (prometheus.get("JmxExporter") or {}).get("EnabledInBroker"),
        "node": (prometheus.get("NodeExporter") or {}).get("EnabledInBroker"),
    }


def _named(msk, name: str) -> list:
    """Every cluster ListClusters returns under the exact name, across all pages."""
    found, token = [], None
    for _ in range(20):
        kwargs = {"ClusterNameFilter": name}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_clusters(**kwargs)
        found += [c for c in page.get("ClusterInfoList", []) if c["ClusterName"] == name]
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListClusters was still paging after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCluster accepts OpenMonitoring with both Prometheus exporters disabled, and the ACTIVE
    cluster reports both exporters off through DescribeCluster and ListClusters.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/enable-open-monitoring-at-creation.html
    """
    msk = ctx.client("kafka")
    request = _cluster_request(ctx, "openmon-off")
    request["OpenMonitoring"] = {
        "Prometheus": {
            "JmxExporter": {"EnabledInBroker": False},
            "NodeExporter": {"EnabledInBroker": False},
        }
    }
    arn = msk.create_cluster(**request)["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _retire_cluster(msk, a))
    state = _await(
        lambda: _cluster_state(msk, arn), lambda s: s in ("ACTIVE", "FAILED"),
        limit_s=_spare(ctx, 2400.0), what="the cluster becoming ACTIVE",
    )
    assert state == "ACTIVE", f"the cluster settled in {state!r}, expected ACTIVE"
    described = _exporters(msk.describe_cluster(ClusterArn=arn)["ClusterInfo"])
    assert described == {"jmx": False, "node": False}, f"DescribeCluster reports exporters {described!r}"
    listed = _named(msk, request["ClusterName"])
    assert [c["ClusterArn"] == arn for c in listed] == [True], (
        f"ListClusters names {len(listed)} cluster(s) under the name; expected only the created one"
    )
    from_list = _exporters(listed[0])
    assert from_list == described, f"ListClusters reports exporters {from_list!r}, DescribeCluster {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
