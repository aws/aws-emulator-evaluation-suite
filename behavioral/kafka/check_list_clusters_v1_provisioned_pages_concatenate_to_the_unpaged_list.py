"""list-clusters-v1-provisioned-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-clusters-v1-provisioned-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["kafka"]

_CLUSTER_ARN = re.compile(r"^arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{12}:cluster/[A-Za-z0-9-]+/[A-Za-z0-9-]+$")


def _provision(ctx, msk, name: str) -> str:
    """Start a two-broker kafka.t3.small cluster in two zones of the run's network; its ARN."""
    net = ctx.network()
    zones = net.availability_zones
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); two brokers need 2"
    resp = msk.create_cluster(
        ClusterName=name,
        KafkaVersion="3.9.x",
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": "kafka.t3.small",
            "ClientSubnets": [net.subnets[z] for z in zones[:2]],
            "SecurityGroups": [net.security_group_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = resp["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _drop(msk, a))
    assert _CLUSTER_ARN.match(arn), f"CreateCluster returned a ClusterArn of unexpected shape: {arn!r}"
    return arn


def _drop(msk, arn: str, budget_s: float = 3300.0) -> None:
    """DeleteCluster is refused before the cluster settles: wait, delete once, wait until gone."""
    end = time.monotonic() + budget_s
    issued = False
    while True:
        try:
            state = msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETING":
            issued = True
        elif not issued and state in ("ACTIVE", "FAILED"):
            msk.delete_cluster(ClusterArn=arn)
            issued = True
        if time.monotonic() > end:
            raise AssertionError(f"cluster still {state} after {budget_s:.0f}s of teardown")
        time.sleep(30)  # poll-interval: provisioning and deletion take tens of minutes


def _walk(msk, prefix: str, size: int | None) -> list:
    """ListClusters under the name filter, following NextToken; at ``size`` per page when given."""
    out, token = [], None
    for _ in range(10):
        kwargs = {"ClusterNameFilter": prefix}
        if size is not None:
            kwargs["MaxResults"] = size
        if token:
            kwargs["NextToken"] = token
        page = msk.list_clusters(**kwargs)
        batch = page["ClusterInfoList"]
        if size is not None:
            assert len(batch) <= size, f"a MaxResults={size} page held {len(batch)} clusters"
        out.extend(c["ClusterArn"] for c in batch)
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError(f"ListClusters still returned a NextToken after 10 pages ({len(out)} items)")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListClusters paged at one cluster per page returns exactly the unpaged list under the same
    name filter: both created clusters, each once, so no page repeats or drops one."""
    msk = ctx.client("kafka")
    prefix = ctx.unique_name("sim2real-v1pg")
    own = {_provision(ctx, msk, f"{prefix}-a"), _provision(ctx, msk, f"{prefix}-b")}

    left = ctx.time_left()
    end = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 60.0)))
    while set(whole := _walk(msk, prefix, None)) != own:
        if time.monotonic() > end:
            raise AssertionError(f"the unpaged list never held both clusters: {len(set(whole) & own)} of 2")
        time.sleep(2)
    assert len(whole) == 2, f"the unpaged list under the filter held {len(whole)} entries, expected 2"

    paged = _walk(msk, prefix, 1)
    assert len(paged) == len(set(paged)), f"paging listed a cluster twice: {len(paged)} items"
    assert sorted(paged) == sorted(whole), (
        f"the concatenated pages ({len(paged)} items, {len(set(paged) & own)} own) differ from the unpaged list"
    )
    two = msk.list_clusters(ClusterNameFilter=prefix, MaxResults=2)
    assert sorted(c["ClusterArn"] for c in two["ClusterInfoList"]) == sorted(own), (
        f"a MaxResults=2 page held {len(two['ClusterInfoList'])} of the 2 clusters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
