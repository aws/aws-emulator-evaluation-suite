"""cluster-rename-onto-live-cluster-identifier-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-rename-onto-live-cluster-identifier-rejected"
GROUP = "clusters"
SERVICES = ["rds"]

_DB_USER = "dbrenamer"


def _budget(ctx, default_s: float, share: float = 0.3) -> float:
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


def _by_resource_id(rds, resource_id: str) -> list[dict]:
    pages = rds.get_paginator("describe_db_clusters").paginate(
        Filters=[{"Name": "db-cluster-resource-id", "Values": [resource_id]}]
    )
    return [c for page in pages for c in page["DBClusters"]]


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-clurn-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="cluster rename subnets",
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


def _drop_cluster(rds, resource_id: str) -> None:
    """Delete the cluster with ``resource_id`` under whatever identifier it holds now, then wait."""
    for row in _by_resource_id(rds, resource_id):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=row["DBClusterIdentifier"], SkipFinalSnapshot=True)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                continue
            if code != "InvalidDBClusterStateFault":
                raise
    _until(lambda: _by_resource_id(rds, resource_id), lambda rows: rows == [],
           budget_s=900.0, what=f"cluster {resource_id} gone", pause_s=10.0)


def _create_cluster(ctx, rds, cluster_id: str, group: str) -> str:
    made = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername=_DB_USER,
        MasterUserPassword=secrets.token_urlsafe(18),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBCluster"]
    resource_id = made["DbClusterResourceId"]
    ctx.on_cleanup(lambda rid=resource_id: _drop_cluster(rds, rid))
    assert made["DBClusterIdentifier"] == cluster_id, (
        f"CreateDBCluster returned identifier {made['DBClusterIdentifier']!r}, expected {cluster_id!r}"
    )
    assert resource_id.startswith("cluster-") and len(resource_id) > len("cluster-"), (
        f"CreateDBCluster returned resource id {resource_id!r}, not the cluster-<ID> shape"
    )
    return resource_id


def _available(rds, resource_id: str, cluster_id: str) -> list[dict]:
    return [c for c in _by_resource_id(rds, resource_id)
            if c["DBClusterIdentifier"] == cluster_id and c["Status"] == "available"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster renaming a cluster onto a live cluster's identifier fails DBClusterAlreadyExistsFault
    and leaves both clusters as they were; a rename to a free identifier keeps the cluster's resource id.
    """
    rds = ctx.client("rds")
    group = _subnet_group(ctx, rds)
    first_id = ctx.unique_name("sim2real-clurn-a-")
    second_id = ctx.unique_name("sim2real-clurn-b-")
    first_rid = _create_cluster(ctx, rds, first_id, group)
    second_rid = _create_cluster(ctx, rds, second_id, group)
    for rid, cid in ((first_rid, first_id), (second_rid, second_id)):
        _until(lambda r=rid, c=cid: _available(rds, r, c), bool,
               budget_s=_budget(ctx, 1200.0), what=f"cluster {cid} available", pause_s=10.0)

    code, message = _refusal(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=first_id, NewDBClusterIdentifier=second_id, ApplyImmediately=True,
    ))
    assert code == "DBClusterAlreadyExistsFault", f"renaming onto a live identifier gave {code!r}"
    expected = f"DB Cluster with identifier {second_id} already exists, please pick another identifier."
    assert message == expected, f"the refusal message was {message!r}, expected {expected!r}"

    first_rows = rds.describe_db_clusters(DBClusterIdentifier=first_id)["DBClusters"]
    assert [c["DbClusterResourceId"] for c in first_rows] == [first_rid], (
        f"after the refused rename the first identifier resolves to {first_rows!r}"
    )
    second_rows = rds.describe_db_clusters(DBClusterIdentifier=second_id)["DBClusters"]
    assert [c["DbClusterResourceId"] for c in second_rows] == [second_rid], (
        "after the refused rename the second identifier no longer resolves to its own cluster: "
        f"{[c['DbClusterResourceId'] for c in second_rows]!r}"
    )

    free_id = ctx.unique_name("sim2real-clurn-c-")
    rds.modify_db_cluster(DBClusterIdentifier=first_id, NewDBClusterIdentifier=free_id, ApplyImmediately=True)
    renamed = _until(lambda: _available(rds, first_rid, free_id), bool,
                     budget_s=_budget(ctx, 900.0), what=f"cluster renamed to {free_id}", pause_s=5.0)
    assert [c["DbClusterResourceId"] for c in renamed] == [first_rid], (
        f"the renamed cluster carries resource ids {[c['DbClusterResourceId'] for c in renamed]!r}"
    )
    old_code, old_message = _refusal(lambda: rds.describe_db_clusters(DBClusterIdentifier=first_id))
    assert old_code == "DBClusterNotFoundFault", f"the identifier given up by the rename gave {old_code!r}"
    assert old_message == f"DBCluster {first_id} not found.", (
        f"the identifier given up by the rename was refused with {old_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
