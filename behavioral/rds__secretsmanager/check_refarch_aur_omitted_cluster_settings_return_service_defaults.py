"""refarch-aur-omitted-cluster-settings-return-service-defaults."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-omitted-cluster-settings-return-service-defaults"
GROUP = "server-side"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster created with the production settings omitted reports the service defaults (retention 1
    day, deletion protection off, port 5432, a minted backup and maintenance window), while fields with
    no default, such as the managed admin secret, stay absent."""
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

    # defaults APPLIED -- present with a specific value, not absent and not null
    assert cluster["BackupRetentionPeriod"] == 1, (
        f"an omitted BackupRetentionPeriod must default to 1 day, got "
        f"{cluster['BackupRetentionPeriod']!r}"
    )
    assert cluster["DeletionProtection"] is False, (
        f"an omitted DeletionProtection must default to False (present, not absent), got "
        f"{cluster.get('DeletionProtection')!r}"
    )
    assert cluster["CopyTagsToSnapshot"] is False, (
        f"an omitted CopyTagsToSnapshot must default to False, got "
        f"{cluster.get('CopyTagsToSnapshot')!r}"
    )
    assert cluster["Port"] == 5432, (
        f"an omitted Port must default to the engine's 5432, got {cluster.get('Port')!r}"
    )
    assert cluster["MultiAZ"] is False, (
        f"a single-writer cluster must report MultiAZ False, got {cluster.get('MultiAZ')!r}"
    )
    assert cluster["IAMDatabaseAuthenticationEnabled"] is False, (
        f"an omitted IAM database auth must default to False, got "
        f"{cluster.get('IAMDatabaseAuthenticationEnabled')!r}"
    )
    assert cluster["StorageEncrypted"] is False, (
        f"an omitted StorageEncrypted must default to False -- encryption at rest is opt-in, which "
        f"is why an audit has to read it; got {cluster.get('StorageEncrypted')!r}"
    )
    assert cluster["EngineMode"] == "provisioned", f"EngineMode is {cluster['EngineMode']!r}"
    assert cluster["ActivityStreamStatus"] == "stopped", (
        f"an omitted activity stream must report status 'stopped', got "
        f"{cluster.get('ActivityStreamStatus')!r}"
    )
    assert cluster["DBClusterParameterGroup"] == f"default.aurora-postgresql{engine_version.split('.')[0]}", (
        f"a cluster with no declared parameter group must be placed in the engine's default group; "
        f"got {cluster['DBClusterParameterGroup']!r} for engine {engine_version!r}"
    )

    # windows are MINTED, not defaulted to a constant: assert the shape, which is what is stable
    for field in ("PreferredBackupWindow", "PreferredMaintenanceWindow"):
        value = cluster.get(field)
        assert isinstance(value, str) and "-" in value and len(value) >= 11, (
            f"{field} must be minted for a cluster that declared none, in a hh:mm-hh:mm form "
            f"(maintenance carries a day prefix); got {value!r}"
        )

    # omissions that stay OMISSIONS -- the strongest of the four row-A claims
    assert "MasterUserSecret" not in cluster, (
        f"a cluster whose password was passed by hand must report NO MasterUserSecret; got "
        f"{cluster.get('MasterUserSecret')!r}. Inventing one would tell an audit that credentials "
        f"are managed and rotating when they are neither"
    )
    assert "PerformanceInsightsEnabled" not in cluster, (
        f"PerformanceInsightsEnabled is an instance-level field and must be absent from a cluster "
        f"description; got {cluster.get('PerformanceInsightsEnabled')!r}"
    )
    for field in ("MonitoringInterval", "MonitoringRoleArn", "ReplicationSourceIdentifier"):
        assert field not in cluster, (
            f"{field} was never declared and must be absent from DescribeDBClusters; got "
            f"{cluster.get(field)!r}"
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
    except rds.exceptions.DBClusterNotFoundFault:
        return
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
