"""refarch-aur-manual-rotate-succeeds-on-rds-managed-secret."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-manual-rotate-succeeds-on-rds-managed-secret"
GROUP = "server-side"
SERVICES = ["rds", "secretsmanager"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A caller's RotateSecret on an RDS-managed admin secret succeeds without a caller-visible
    RotationLambdaARN: it mints a new current version with a changed credential and advances
    LastRotatedDate, so rotation for that secret is RDS's own, not Lambda-based."""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-aur-")
    engine_version = _newest_aurora_postgres_version(rds)
    subnet_group = _network_db_subnet_group(ctx, rds)

    rds.create_db_cluster(
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        EngineVersion=engine_version,
        MasterUsername="dbadmin",
        ManageMasterUserPassword=True,
        DatabaseName="appdb",
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))

    cluster = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available" and c.get("MasterUserSecret", {}).get("SecretStatus")
        == "active",
        timeout_s=600.0, interval_s=5.0,
        description=f"cluster {name} available with an active managed master secret",
    )
    secret_arn = cluster["MasterUserSecret"]["SecretArn"]

    before = sm.describe_secret(SecretId=secret_arn)
    assert before.get("OwningService") == "rds", (
        f"the managed master secret must be owned by rds, got {before.get('OwningService')!r}"
    )
    assert "RotationLambdaARN" not in before, (
        f"an rds-managed secret exposes no caller-visible rotation Lambda, got "
        f"{before.get('RotationLambdaARN')!r}"
    )
    last_rotated_before = before.get("LastRotatedDate")
    old_value = sm.get_secret_value(SecretId=secret_arn)
    old_version_id = old_value["VersionId"]
    assert old_version_id in before["VersionIdsToStages"], (
        f"AWSCURRENT {old_version_id!r} must be one of the secret's own versions "
        f"{sorted(before['VersionIdsToStages'])!r}"
    )

    rotated = sm.rotate_secret(SecretId=secret_arn)
    new_version_id = rotated["VersionId"]
    assert new_version_id != old_version_id, (
        f"RotateSecret on an rds-managed secret must mint a new version, got back the same id "
        f"{new_version_id!r}"
    )

    after = _poll_until(
        lambda: sm.describe_secret(SecretId=secret_arn),
        lambda d: "AWSCURRENT" in d["VersionIdsToStages"].get(new_version_id, []),
        timeout_s=180.0, interval_s=5.0,
        description=f"the new version {new_version_id} of {secret_arn} to become AWSCURRENT",
    )
    assert "AWSCURRENT" not in after["VersionIdsToStages"].get(old_version_id, []), (
        f"the old version {old_version_id!r} must no longer be AWSCURRENT, stages "
        f"{after['VersionIdsToStages'].get(old_version_id)!r}"
    )
    assert after.get("OwningService") == "rds", (
        f"the secret stays owned by rds after a caller-triggered rotation, got "
        f"{after.get('OwningService')!r}"
    )
    assert after.get("LastRotatedDate") != last_rotated_before, (
        f"LastRotatedDate must advance from the triggered rotation, stayed {last_rotated_before!r}"
    )

    # the terminal read is independent of RotateSecret itself, and the bytes are a freshly
    # generated credential no recording could carry -- only that they differ is assertable.
    new_value = sm.get_secret_value(SecretId=secret_arn)
    assert new_value["VersionId"] == new_version_id, (
        f"the AWSCURRENT read must return the version the rotation minted, got "
        f"{new_value['VersionId']!r} instead of {new_version_id!r}"
    )
    assert new_value["SecretString"] != old_value["SecretString"], (
        "the triggered rotation must change the credential payload, not just the version id"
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


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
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
    """Delete the cluster; RDS deletes the managed secret it owns with it. A still-missing
    cluster is gone already; any other failure raises."""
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
