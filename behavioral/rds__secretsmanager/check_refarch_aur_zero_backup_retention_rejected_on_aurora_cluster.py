"""refarch-aur-zero-backup-retention-rejected-on-aurora-cluster."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-zero-backup-retention-rejected-on-aurora-cluster"
GROUP = "server-side"
SERVICES = ["rds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster rejects BackupRetentionPeriod=0 and BackupRetentionPeriod=36 on an Aurora
    cluster with InvalidParameterValue and its exact message, leaves the live retention and status
    unchanged, and then accepts a value inside the documented 1-35 day range."""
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
        BackupRetentionPeriod=7,
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))

    _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0, description=f"cluster {name} available",
    )

    code, message = _error_code(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=name, ApplyImmediately=True, BackupRetentionPeriod=0
    ))
    assert code == "InvalidParameterValue", (
        f"BackupRetentionPeriod=0 must be rejected InvalidParameterValue on an Aurora cluster, got "
        f"{code!r}"
    )
    expected_zero_message = (
        "Invalid backup retention period: 0. Retention period must be between 1 and 35."
    )
    assert message == expected_zero_message, (
        f"expected message {expected_zero_message!r}, got {message!r}"
    )

    # the effect is ABSENT: retention still 7, and the backup window untouched
    still = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    assert still["BackupRetentionPeriod"] == 7, (
        f"the refused modify must leave retention at the declared 7 days, it reads "
        f"{still['BackupRetentionPeriod']!r}"
    )
    assert still["Status"] == "available", (
        f"the refused modify must not move the cluster out of available, it is "
        f"{still['Status']!r}"
    )

    # the upper bound is real too, and it is the same error -- one more probe of the same field
    over, over_message = _error_code(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=name, ApplyImmediately=True, BackupRetentionPeriod=36
    ))
    assert over == "InvalidParameterValue", (
        f"BackupRetentionPeriod=36 is one past the 35-day maximum and must be rejected "
        f"InvalidParameterValue, got {over!r}"
    )
    expected_over_message = (
        "Invalid backup retention period: 36. Retention period must be between 1 and 35."
    )
    assert over_message == expected_over_message, (
        f"expected message {expected_over_message!r}, got {over_message!r}"
    )

    # positive control, same file: a value inside the range applies
    rds.modify_db_cluster(DBClusterIdentifier=name, ApplyImmediately=True, BackupRetentionPeriod=14)
    raised = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
        ["BackupRetentionPeriod"],
        lambda v: v == 14,
        timeout_s=300.0, interval_s=5.0, description=f"cluster {name} retention 14 days",
    )
    assert raised == 14, f"the valid retention change must apply, retention reads {raised!r}"


def _error_code(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it, but it returned {result!r}")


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
    from botocore.exceptions import ClientError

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
    try:
        rds.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise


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
