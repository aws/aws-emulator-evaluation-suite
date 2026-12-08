"""list-clusters-v2-serverless-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-clusters-v2-serverless-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["kafka"]

_ARN = re.compile(r"^arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{12}:cluster/[A-Za-z0-9-]+/[A-Za-z0-9-]+$")


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    budget = wanted_s if left is None else max(30.0, min(wanted_s, left - 60.0))
    return time.monotonic() + budget


def _serverless(ctx, msk, name: str) -> str:
    """Create a serverless cluster with IAM client auth in the run's network; return its ARN."""
    net = ctx.network()
    zones = net.availability_zones
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); a serverless cluster needs 2"
    resp = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [{
                "SubnetIds": [net.subnets[z] for z in zones[:2]],
                "SecurityGroupIds": [net.security_group_id],
            }],
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = resp["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _delete_when_settled(msk, a))
    assert _ARN.match(arn), f"CreateClusterV2 returned a ClusterArn of unexpected shape: {arn!r}"
    assert resp["ClusterName"] == name, f"CreateClusterV2 echoed name {resp['ClusterName']!r}"
    return arn


def _delete_when_settled(msk, arn: str, budget_s: float = 2400.0) -> None:
    """DeleteCluster is refused while CREATING, so wait for a settled state, delete, then wait gone."""
    end = time.monotonic() + budget_s
    deleted = False
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not deleted and state in ("ACTIVE", "FAILED"):
            msk.delete_cluster(ClusterArn=arn)
            deleted = True
        elif state == "DELETING":
            deleted = True
        if time.monotonic() > end:
            raise AssertionError(f"cluster still {state} after {budget_s:.0f}s of teardown")
        time.sleep(15)  # poll-interval: creation and deletion take minutes; keeps the call count low


def _unpaged(msk, prefix: str) -> list:
    resp = msk.list_clusters_v2(ClusterNameFilter=prefix, ClusterTypeFilter="SERVERLESS")
    assert "NextToken" not in resp or not resp["NextToken"], (
        f"an unpaged list of at most three clusters still carried a NextToken: {resp.get('NextToken')!r}"
    )
    return [c["ClusterArn"] for c in resp["ClusterInfoList"]]


def _paged(msk, prefix: str) -> list:
    """Every page at MaxResults=1, following NextToken; each page holds at most one cluster."""
    arns, token = [], None
    for _ in range(10):
        kwargs = {"ClusterNameFilter": prefix, "ClusterTypeFilter": "SERVERLESS", "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_clusters_v2(**kwargs)
        items = page["ClusterInfoList"]
        assert len(items) <= 1, f"a MaxResults=1 page held {len(items)} clusters"
        arns.extend(c["ClusterArn"] for c in items)
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError(f"paging two clusters still had a NextToken after 10 pages; got {len(arns)}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListClustersV2 paged one cluster at a time yields exactly the unpaged list: each serverless
    cluster under the name prefix once, none twice, and on no page a cluster outside the prefix;
    a PROVISIONED type filter lists none of them."""
    msk = ctx.client("kafka")
    root = ctx.unique_name("sim2real-pg")
    prefix = f"{root}-in"
    own = {_serverless(ctx, msk, f"{prefix}-a"), _serverless(ctx, msk, f"{prefix}-b")}
    decoy = _serverless(ctx, msk, f"{root}-out")

    end = _deadline(ctx, 300.0)
    while set(wider := _unpaged(msk, root)) != own | {decoy}:
        if time.monotonic() > end:
            raise AssertionError(f"the list under the shared root never held all 3 clusters: {len(set(wider))} listed")
        time.sleep(2)
    assert len(wider) == 3, f"the list under the shared root held {len(wider)} entries, expected 3"

    unpaged = _unpaged(msk, prefix)
    assert sorted(unpaged) == sorted(own), (
        f"the unpaged list under the prefix held {len(unpaged)} entries ({len(set(unpaged) & own)} of 2 inside, "
        f"decoy listed: {decoy in unpaged})"
    )

    paged = _paged(msk, prefix)
    assert decoy not in paged, "a MaxResults=1 page listed the cluster outside the name prefix"
    assert len(paged) == len(set(paged)), f"paging returned a cluster twice: {len(paged)} items"
    assert sorted(paged) == sorted(unpaged), (
        f"the concatenated pages ({len(paged)} items, {len(set(paged) & own)} own) differ from the unpaged list"
    )

    other = msk.list_clusters_v2(ClusterNameFilter=root, ClusterTypeFilter="PROVISIONED")
    assert other["ClusterInfoList"] == [], (
        f"a PROVISIONED type filter still listed {len(other['ClusterInfoList'])} serverless cluster(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
