"""modify-cluster-endpoint-excluded-members-set-on-custom-endpoint."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-endpoint-excluded-members-set-on-custom-endpoint"
GROUP = "cluster-endpoint"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_CLASS = "db.t4g.medium"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 1200.0):
    """Read until ``done(value)``, backing off from 2 s; raises when the time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60))
    end = time.monotonic() + cap
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached in {cap:.0f}s, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)  # provisioning takes minutes


def _absent(read, code: str):
    """A probe that is True once ``read()`` raises ``code``."""

    def probe() -> bool:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return True
            raise
        return False

    return probe


def _cluster(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _delete_cluster(ctx, rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait(ctx, _absent(lambda: _cluster(rds, cluster_id), "DBClusterNotFoundFault"), bool,
          f"deletion of cluster {cluster_id}")


def _instance(rds, instance_id: str) -> dict:
    return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]


def _delete_instance(ctx, rds, instance_id: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait(ctx, _absent(lambda: _instance(rds, instance_id), "DBInstanceNotFound"), bool,
          f"deletion of instance {instance_id}")


def _aurora(ctx, rds, prefix: str, tag_list: list) -> tuple[str, str]:
    """A one-instance Aurora PostgreSQL 16 cluster in the run network: (cluster, instance)."""
    net = ctx.network()
    subnet_group = ctx.unique_name(f"{prefix}sng-").lower()
    cluster_id = ctx.unique_name(f"{prefix}c-").lower()
    instance_id = ctx.unique_name(f"{prefix}i-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real aurora",
        SubnetIds=list(net.subnet_ids), Tags=tag_list,
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault",
    ))
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine=_ENGINE, EngineVersion="16",
        MasterUsername="app_admin", MasterUserPassword="Sim2Real#pass91",
        DBSubnetGroupName=subnet_group, Tags=tag_list,
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, cluster_id))
    _wait(ctx, lambda: _cluster(rds, cluster_id), lambda c: c["Status"] == "available",
          f"cluster {cluster_id} available")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id, Engine=_ENGINE,
        DBInstanceClass=_CLASS, PubliclyAccessible=False, Tags=tag_list,
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, instance_id))
    _wait(ctx, lambda: _instance(rds, instance_id),
          lambda i: i["DBInstanceStatus"] == "available", f"instance {instance_id} available")
    return cluster_id, instance_id


def _endpoint(rds, endpoint_id: str) -> dict:
    return rds.describe_db_cluster_endpoints(
        DBClusterEndpointIdentifier=endpoint_id
    )["DBClusterEndpoints"][0]


def _delete_endpoint(ctx, rds, endpoint_id: str) -> None:
    try:
        rds.delete_db_cluster_endpoint(DBClusterEndpointIdentifier=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterEndpointNotFoundFault":
            raise
    _wait(ctx, lambda: rds.describe_db_cluster_endpoints(
        DBClusterEndpointIdentifier=endpoint_id)["DBClusterEndpoints"],
        lambda eps: eps == [], f"deletion of endpoint {endpoint_id}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyDBClusterEndpoint with ExcludedMembers sets the custom endpoint's excluded list to the
    named instance and leaves its static list empty, on the endpoint of the cluster it was made on.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterEndpoint.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-custom-endpoint-creating.html
    """
    rds = ctx.client("rds")
    cluster_id, instance_id = _aurora(ctx, rds, "sim2real-cepx-", _TAGS)
    endpoint_id = ctx.unique_name("sim2real-cepx-ep-").lower()

    rds.create_db_cluster_endpoint(
        DBClusterIdentifier=cluster_id, DBClusterEndpointIdentifier=endpoint_id,
        EndpointType="ANY", Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_endpoint(ctx, rds, endpoint_id))
    before = _wait(ctx, lambda: _endpoint(rds, endpoint_id), lambda e: e["Status"] == "available",
                   f"endpoint {endpoint_id} available")
    assert (before["StaticMembers"], before["ExcludedMembers"]) == ([], []), (
        f"a new endpoint with no members named reads static={before['StaticMembers']!r} "
        f"excluded={before['ExcludedMembers']!r}"
    )

    answer = rds.modify_db_cluster_endpoint(
        DBClusterEndpointIdentifier=endpoint_id, ExcludedMembers=[instance_id]
    )
    assert answer["ExcludedMembers"] == [instance_id], (
        f"ModifyDBClusterEndpoint answered ExcludedMembers={answer['ExcludedMembers']!r}, "
        f"expected [{instance_id!r}]"
    )
    excluded = _wait(ctx, lambda: _endpoint(rds, endpoint_id),
                     lambda e: e["Status"] == "available" and e["ExcludedMembers"] != [],
                     f"endpoint {endpoint_id} with an excluded member")
    assert excluded["ExcludedMembers"] == [instance_id], (
        f"the endpoint reads ExcludedMembers={excluded['ExcludedMembers']!r}, "
        f"expected [{instance_id!r}]"
    )
    assert excluded["StaticMembers"] == [], (
        f"excluding a member left static members {excluded['StaticMembers']!r}"
    )
    assert excluded["CustomEndpointType"] == "ANY", (
        f"the endpoint type changed to {excluded['CustomEndpointType']!r}"
    )
    assert excluded["DBClusterIdentifier"] == cluster_id, (
        f"the endpoint names cluster {excluded['DBClusterIdentifier']!r}, not {cluster_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
