"""refarch-aur-reader-endpoint-exists-with-zero-reader-instances."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-reader-endpoint-exists-with-zero-reader-instances"
GROUP = "server-side"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Aurora cluster exposes a reader endpoint minted by the CLUSTER, not by any reader
    instance: with zero members it still reports a `cluster-ro-` host, distinct from the writer's
    `cluster-` host but sharing its DNS suffix, hosted zone and port with it.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-aur-")
    engine_version = _newest_aurora_postgres_version(rds)

    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_cluster(
        DBSubnetGroupName=subnet_group,
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        EngineVersion=engine_version,
        MasterUsername="dbadmin",
        MasterUserPassword="Sim2Real-Passw0rd-1234",
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))

    cluster = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0, description=f"cluster {name} available",
    )

    # cardinality FIRST: there is genuinely nothing behind the reader endpoint
    members = cluster["DBClusterMembers"]
    assert members == [], (
        f"this cluster was created with no instances, so DBClusterMembers must be empty; got "
        f"{members!r}"
    )
    assert cluster["ReadReplicaIdentifiers"] == [], (
        f"ReadReplicaIdentifiers must be an empty list, got {cluster['ReadReplicaIdentifiers']!r}"
    )

    writer_host = cluster["Endpoint"]
    reader_host = cluster["ReaderEndpoint"]
    assert reader_host and reader_host != writer_host, (
        f"the cluster must expose a reader endpoint distinct from the writer endpoint even with 0 "
        f"readers; writer={writer_host!r} reader={reader_host!r}"
    )
    assert reader_host.startswith(f"{name}.cluster-ro-"), (
        f"the reader endpoint is derived from the cluster identifier with a 'cluster-ro-' infix; "
        f"got {reader_host!r} for cluster {name!r}"
    )
    assert writer_host.startswith(f"{name}.cluster-"), (
        f"the writer endpoint is derived from the cluster identifier with a 'cluster-' infix; got "
        f"{writer_host!r}"
    )
    assert not writer_host.startswith(f"{name}.cluster-ro-"), (
        f"the writer endpoint must not be the reader one; got {writer_host!r}"
    )

    # both hosts live in the same DNS zone: same suffix after the per-cluster prefix, and one
    # HostedZoneId for the pair
    writer_suffix = writer_host.split(".", 2)[-1]
    reader_suffix = reader_host.split(".", 2)[-1]
    assert writer_suffix and writer_suffix == reader_suffix, (
        f"both endpoints must sit under the same non-empty DNS suffix; writer "
        f"suffix {writer_suffix!r}, reader suffix {reader_suffix!r}"
    )
    zone = cluster.get("HostedZoneId")
    assert isinstance(zone, str) and zone, (
        f"the cluster must report the hosted zone its endpoints live in, got {zone!r}"
    )
    assert isinstance(cluster["Port"], int) and cluster["Port"] > 0, (
        f"both endpoints are reached on the cluster's single port; Port is {cluster['Port']!r}"
    )


def _newest_aurora_postgres_version(rds) -> str:
    """The newest Aurora PostgreSQL 16.x version this region offers (derived, never hardcoded)."""
    versions: list[str] = []
    if rds.can_paginate("describe_db_engine_versions"):
        for page in rds.get_paginator("describe_db_engine_versions").paginate(
            Engine="aurora-postgresql"
        ):
            versions.extend(v["EngineVersion"] for v in page["DBEngineVersions"])
    else:
        versions = [v["EngineVersion"]
                    for v in rds.describe_db_engine_versions(Engine="aurora-postgresql")
                    ["DBEngineVersions"]]
    sixteen = [v for v in versions if v.startswith("16.")]
    assert sixteen, f"no Aurora PostgreSQL 16.x version offered here; saw {versions!r}"
    return sixteen[-1]


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _delete_cluster(ctx, name: str) -> None:
    """Clear deletion protection if set, then delete with no final snapshot."""
    rds = ctx.client("rds")
    try:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    if cluster.get("DeletionProtection"):
        rds.modify_db_cluster(
            DBClusterIdentifier=name, DeletionProtection=False, ApplyImmediately=True
        )
    rds.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True)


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
