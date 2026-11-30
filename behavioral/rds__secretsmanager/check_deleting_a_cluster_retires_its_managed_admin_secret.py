"""deleting-a-cluster-retires-its-managed-admin-secret."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-cluster-retires-its-managed-admin-secret"
GROUP = "secrets"
SERVICES = ['rds', 'secretsmanager']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))
        val = fn()
    return val


def _cluster(rds, cluster_id):
    """DescribeDBClusters for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _wait_cluster_available(rds, cluster_id, *, timeout_s=1500.0):
    """Poll a DB cluster to 'available' and return its describe payload."""
    cl = _poll(lambda: _cluster(rds, cluster_id),
               lambda c: c is not None and c.get("Status") == "available",
               timeout_s=timeout_s, interval_s=2)
    assert cl is not None, f"DB cluster {cluster_id} vanished while waiting for 'available'"
    assert cl["Status"] == "available", (
        f"DB cluster {cluster_id} did not reach 'available' within {timeout_s}s; "
        f"last status {cl['Status']!r}")
    return cl


def _delete_cluster(rds, cluster_id):
    """Best-effort teardown: delete a cluster with no final snapshot once its members are gone."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    _poll(lambda: _cluster(rds, cluster_id), lambda c: c is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting an Aurora cluster whose admin password RDS manages retires the secret: once the
    cluster is gone the secret is absent or scheduled for deletion.
    """
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    cluster_id = ctx.unique_name("sim2real-behav-cl-")
    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql", MasterUsername=_USER,
        ManageMasterUserPassword=True, DeletionProtection=False, Tags=_TAGS,
        DBSubnetGroupName=_network_db_subnet_group(ctx, rds))["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(rds, cluster_id))
    arn = created["MasterUserSecret"]["SecretArn"]
    live = sm.describe_secret(SecretId=arn)
    assert live.get("DeletedDate") is None and live.get("OwningService") == "rds", f"fresh secret {live!r}"
    _wait_cluster_available(rds, cluster_id, timeout_s=_budget_s(ctx, 1500.0))
    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    gone = _poll(lambda: _cluster(rds, cluster_id), lambda c: c is None, timeout_s=_budget_s(ctx, 1500), interval_s=2)
    assert gone is None, f"cluster still described as {gone and gone['Status']!r}"

    def state():
        try:
            return "retired" if sm.describe_secret(SecretId=arn).get("DeletedDate") else "live"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "retired"
            raise

    final = _poll(state, lambda s: s == "retired", timeout_s=_budget_s(ctx, 300), interval_s=2)
    assert final == "retired", f"managed secret {arn} is still {final!r} after its cluster was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
