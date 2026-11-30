"""refarch-aur-cluster-config-round-trips-production-settings."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-cluster-config-round-trips-production-settings"
GROUP = "server-side"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every production-readiness setting declared on an Aurora Serverless v2 cluster -- deletion
    protection, encryption, backup retention, tag propagation, the Data API and the ACU range -- comes
    back unchanged from a LATER DescribeDBClusters, and encryption resolves to a real, enabled KMS key.
    """
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-aur-")
    engine_version = _newest_aurora_postgres_version(rds)
    subnet_group = _network_db_subnet_group(ctx, rds)

    declared = {
        "DBClusterIdentifier": name,
        "Engine": "aurora-postgresql",
        "EngineVersion": engine_version,
        "MasterUsername": "dbadmin",
        "MasterUserPassword": "Sim2Real-Passw0rd-1234",
        "DatabaseName": "appdb",
        "DBSubnetGroupName": subnet_group,
        "ServerlessV2ScalingConfiguration": {"MinCapacity": 0.5, "MaxCapacity": 4.0},
        "DeletionProtection": False,
        "StorageEncrypted": True,
        "EnableHttpEndpoint": True,
        "CopyTagsToSnapshot": True,
        "BackupRetentionPeriod": 7,
        "PreferredBackupWindow": "07:30-08:00",
        "Tags": [{"Key": "sim2real", "Value": "refarch-aur"}],
    }
    created = rds.create_db_cluster(**declared)["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))
    assert created["DBClusterIdentifier"] == name, (
        f"CreateDBCluster echoed identifier {created['DBClusterIdentifier']!r}, sent {name!r}"
    )

    cluster = _poll_until(
        lambda: _describe(rds, name),
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0, description=f"cluster {name} available",
    )

    assert cluster["Engine"] == "aurora-postgresql", f"Engine came back {cluster['Engine']!r}"
    assert cluster["EngineVersion"] == engine_version, (
        f"EngineVersion came back {cluster['EngineVersion']!r}, declared {engine_version!r}"
    )
    assert cluster["DatabaseName"] == "appdb", f"DatabaseName came back {cluster['DatabaseName']!r}"
    assert cluster["MasterUsername"] == "dbadmin", (
        f"MasterUsername came back {cluster['MasterUsername']!r}"
    )
    assert cluster["DeletionProtection"] is False, (
        f"DeletionProtection was declared False and came back {cluster['DeletionProtection']!r}"
    )
    assert cluster["StorageEncrypted"] is True, (
        f"StorageEncrypted was declared True and came back {cluster['StorageEncrypted']!r}"
    )
    assert cluster["BackupRetentionPeriod"] == 7, (
        f"BackupRetentionPeriod was declared 7 and came back "
        f"{cluster['BackupRetentionPeriod']!r} -- retention is the first thing a production review "
        f"reads"
    )
    assert cluster["PreferredBackupWindow"] == "07:30-08:00", (
        f"PreferredBackupWindow came back {cluster['PreferredBackupWindow']!r}"
    )
    assert cluster["CopyTagsToSnapshot"] is True, (
        f"CopyTagsToSnapshot was declared True and came back {cluster['CopyTagsToSnapshot']!r}"
    )
    assert cluster["HttpEndpointEnabled"] is True, (
        f"EnableHttpEndpoint=True must be reported as HttpEndpointEnabled=True (the request and "
        f"response field names differ); got {cluster.get('HttpEndpointEnabled')!r}"
    )

    # the nested scaling structure stays a map with both floats intact
    scaling = cluster["ServerlessV2ScalingConfiguration"]
    assert scaling == {"MinCapacity": 0.5, "MaxCapacity": 4.0}, (
        f"the declared ACU range must round-trip as a nested map, got {scaling!r}"
    )
    # ... and a Serverless v2 cluster reports EngineMode 'provisioned', NOT 'serverless'
    assert cluster["EngineMode"] == "provisioned", (
        f"an Aurora Serverless v2 cluster reports EngineMode 'provisioned' -- 'serverless' is the "
        f"retired v1 mode; got {cluster['EngineMode']!r}"
    )

    # the encryption declaration resolves: a real, enabled KMS key in this region
    assert cluster["StorageEncryptionType"] == "sse-kms", (
        f"StorageEncryptionType came back {cluster.get('StorageEncryptionType')!r}"
    )
    key_arn = cluster["KmsKeyId"]
    assert key_arn.startswith(f"arn:aws:kms:{ctx.region}:"), (
        f"an encrypted cluster with no declared key must report one in its own region, got "
        f"{key_arn!r}"
    )
    meta = ctx.client("kms").describe_key(KeyId=key_arn)["KeyMetadata"]
    assert meta["KeyState"] == "Enabled", f"the cluster's KMS key is {meta['KeyState']!r}"

    tags_now = {t["Key"]: t["Value"] for t in cluster.get("TagList") or []}
    assert tags_now.get("sim2real") == "refarch-aur", (
        f"the tag declared at create must appear in TagList, got {tags_now!r}"
    )


# ===== helpers =====
def _newest_aurora_postgres_version(rds) -> str:
    """The newest Aurora PostgreSQL 16.x version this region offers.

    Derived, never hardcoded: a pinned version that a region has
    retired fails create with an error that reads exactly like a fidelity gap.
    """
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
    return max(sixteen, key=lambda v: tuple(int(p) if p.isdigit() else -1 for p in v.split(".")))


def _network_db_subnet_group(ctx, rds) -> str:
    """A DB subnet group over the run's own network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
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


def _describe(rds, name: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
