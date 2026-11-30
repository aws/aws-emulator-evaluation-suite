"""refarch-aur-master-secret-appears-only-when-management-is-turned-on."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-master-secret-appears-only-when-management-is-turned-on"
GROUP = "server-side"
SERVICES = ["rds", "secretsmanager"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster whose admin password was passed by hand reports no managed secret; turning management on
    with ModifyDBCluster makes the managed secret appear, reach 'active', and resolve in Secrets Manager
    as a secret owned by rds."""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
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
        DatabaseName="appdb",
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))

    before = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0, description=f"cluster {name} available",
    )
    assert "MasterUserSecret" not in before, (
        f"a cluster created with an explicit MasterUserPassword must report no MasterUserSecret; "
        f"got {before.get('MasterUserSecret')!r}"
    )
    assert before["MasterUsername"] == "dbadmin", (
        f"the MasterUsername is still reported either way, got {before['MasterUsername']!r}"
    )

    # the one thing that changes
    rds.modify_db_cluster(
        DBClusterIdentifier=name, ManageMasterUserPassword=True, ApplyImmediately=True
    )
    after = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=600.0, interval_s=5.0,
        description=f"cluster {name} reports an active managed MasterUserSecret",
    )
    managed = after["MasterUserSecret"]
    assert managed["SecretStatus"] == "active", (
        f"after enabling management the secret must reach 'active', got {managed['SecretStatus']!r}"
    )
    secret_arn = managed["SecretArn"]
    resolved = sm.describe_secret(SecretId=secret_arn)
    assert resolved["ARN"] == secret_arn, (
        f"the newly reported secret ARN must resolve in Secrets Manager; DescribeSecret returned "
        f"{resolved['ARN']!r} for {secret_arn!r}"
    )
    assert resolved.get("OwningService") == "rds", (
        f"the secret RDS just minted must be owned by rds, got {resolved.get('OwningService')!r}"
    )
    assert after["MasterUsername"] == "dbadmin", (
        f"enabling management must not change the MasterUsername, got {after['MasterUsername']!r}"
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
    """Clear deletion protection if set, then delete with no final snapshot; a failed delete raises."""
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
