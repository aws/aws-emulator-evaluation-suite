"""cluster-filter-lookup-empties-once-deleted-while-identifier-lookup-faults."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-filter-lookup-empties-once-deleted-while-identifier-lookup-faults"
GROUP = "clusters"
SERVICES = ["rds"]

_DB_USER = "dbadmin"


def _budget(ctx, default_s: float, share: float = 0.5) -> float:
    """A wait bound: ``default_s``, capped by a share of the time the runner still allows."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left * share))


def _until(probe, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Read ``probe()`` until ``done`` holds on it; raise naming ``what`` and the last read."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _by_filter(rds, cluster_id: str) -> list[dict]:
    pages = rds.get_paginator("describe_db_clusters").paginate(
        Filters=[{"Name": "db-cluster-id", "Values": [cluster_id]}]
    )
    return [c for page in pages for c in page["DBClusters"]]


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-clufl-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="cluster lookup subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop() -> None:
        for attempt in range(8):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                    raise
            time.sleep(min(30.0, 2.0 * 2**attempt))

    ctx.on_cleanup(drop)
    return name


def _drop_cluster(ctx, rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "DBClusterNotFoundFault":
            return
        if code != "InvalidDBClusterStateFault":
            raise
    _until(lambda: _by_filter(rds, cluster_id), lambda rows: rows == [],
           budget_s=900.0, what=f"cluster {cluster_id} gone", pause_s=10.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster lookup by db-cluster-id filter, given its identifier or ARN, lists it once it is
    available and an empty list once it is deleted, while the same cluster named by
    DBClusterIdentifier then fails DBClusterNotFoundFault.
    """
    rds = ctx.client("rds")
    group = _subnet_group(ctx, rds)
    cluster_id = ctx.unique_name("sim2real-clufl-")

    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername=_DB_USER,
        MasterUserPassword=secrets.token_urlsafe(18),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBCluster"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, cluster_id))
    arn_pattern = rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:{re.escape(cluster_id)}"
    assert re.fullmatch(arn_pattern, created["DBClusterArn"]), (
        f"CreateDBCluster returned ARN {created['DBClusterArn']!r}, not the cluster ARN shape"
    )
    resource_id = created["DbClusterResourceId"]
    assert re.fullmatch(r"cluster-[A-Z0-9]+", resource_id), (
        f"CreateDBCluster returned resource id {resource_id!r}, not the cluster-<ID> shape"
    )

    rows = _until(
        lambda: _by_filter(rds, cluster_id),
        lambda found: len(found) == 1 and found[0]["Status"] == "available",
        budget_s=_budget(ctx, 1200.0), what=f"cluster {cluster_id} available", pause_s=10.0,
    )
    listed = rows[0]
    assert listed["DBClusterIdentifier"] == cluster_id, (
        f"the filter listed cluster {listed['DBClusterIdentifier']!r}, expected {cluster_id!r}"
    )
    assert listed["DbClusterResourceId"] == resource_id, (
        f"the listed cluster's resource id {listed['DbClusterResourceId']!r} is not the created one"
    )
    arn_rows = _by_filter(rds, created["DBClusterArn"])
    assert [c["DbClusterResourceId"] for c in arn_rows] == [resource_id], (
        f"the filter by the live cluster's ARN listed {len(arn_rows)} cluster(s), "
        "expected only the created one"
    )
    named = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
    assert [c["Status"] for c in named] == ["available"], (
        f"the identifier lookup gave statuses {[c['Status'] for c in named]!r}, expected ['available']"
    )

    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    _until(lambda: _by_filter(rds, cluster_id), lambda found: found == [],
           budget_s=_budget(ctx, 900.0), what=f"cluster {cluster_id} gone from the filter", pause_s=10.0)

    by_arn = _by_filter(rds, created["DBClusterArn"])
    assert by_arn == [], f"the filter by the deleted cluster's ARN still lists {by_arn!r}"
    code, message = _refusal(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id))
    assert code == "DBClusterNotFoundFault", f"the identifier lookup of a deleted cluster gave {code!r}"
    expected = f"DBCluster {cluster_id} not found."
    assert message == expected, f"the not-found message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
