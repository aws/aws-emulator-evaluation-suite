"""refarch-aur-never-rotated-secret-omits-every-rotation-field."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-never-rotated-secret-omits-every-rotation-field"
GROUP = "server-side"
SERVICES = ["rds", "secretsmanager"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A hand-created secret holding a live Aurora cluster's admin password omits every rotation field
    (absent, not false or null) across a PutSecretValue, and the cluster never adopts it as managed."""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    cluster_name = ctx.unique_name("sim2real-aur-")
    secret_name = ctx.unique_name("sim2real-aur-secret-")
    password = "Sim2Real-Passw0rd-1234"
    engine_version = _newest_aurora_postgres_version(rds)

    created = sm.create_secret(
        Name=secret_name,
        Description="sim2real refarch-aur database credentials",
        SecretString=f'{{"username":"dbadmin","password":"{password}"}}',
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(
        lambda: sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
    )

    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_cluster(
        DBSubnetGroupName=subnet_group,
        DBClusterIdentifier=cluster_name,
        Engine="aurora-postgresql",
        EngineVersion=engine_version,
        MasterUsername="dbadmin",
        MasterUserPassword=password,
        DatabaseName="appdb",
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, cluster_name))

    cluster = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_name)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0,
        description=f"cluster {cluster_name} available",
    )
    assert "MasterUserSecret" not in cluster, (
        f"a cluster whose MasterUserPassword was passed by hand must report no MasterUserSecret; "
        f"got {cluster.get('MasterUserSecret')!r}"
    )

    described = sm.describe_secret(SecretId=secret_name)
    assert described["ARN"] == created["ARN"], (
        f"DescribeSecret reports ARN {described['ARN']!r}, CreateSecret returned {created['ARN']!r}"
    )
    assert described["Name"] == secret_name, f"the secret's name came back {described['Name']!r}"

    rotation_fields = (
        "RotationEnabled", "RotationRules", "RotationLambdaARN",
        "LastRotatedDate", "NextRotationDate",
    )
    present = [f for f in rotation_fields if f in described]
    assert present == [], (
        f"a hand-passed cluster secret that has never had rotation configured must omit every "
        f"rotation field; DescribeSecret returned {present!r} with values "
        f"{ {f: described.get(f) for f in present} !r}"
    )

    # what IS present, so the absence above is not simply a thin response
    stages = sorted(s for v in described["VersionIdsToStages"].values() for s in v)
    assert stages == ["AWSCURRENT"], (
        f"a fresh secret has exactly one version staged AWSCURRENT, got {stages!r}"
    )
    assert described.get("CreatedDate") is not None, (
        f"the secret must report a CreatedDate, got {described.get('CreatedDate')!r}"
    )
    assert "DeletedDate" not in described, (
        f"a live secret must not report a DeletedDate, got {described.get('DeletedDate')!r}"
    )
    tags_now = {t["Key"]: t["Value"] for t in described.get("Tags") or []}
    assert tags_now.get("sim2real") == "refarch-aur", (
        f"the tag declared at create must round-trip, tags are {tags_now!r}"
    )

    # the differential barrier: a REAL mutation of the secret, then reads of BOTH sides
    put = sm.put_secret_value(
        SecretId=secret_name,
        SecretString='{"username":"dbadmin","password":"Sim2Real-Passw0rd-5678"}',
    )
    assert put["VersionStages"] == ["AWSCURRENT"], (
        f"the new version must be staged AWSCURRENT, got {put['VersionStages']!r}"
    )
    after_secret = sm.describe_secret(SecretId=secret_name)
    assert sorted(after_secret["VersionIdsToStages"]) != sorted(described["VersionIdsToStages"]), (
        "the write must have produced a new version, so the read below is a fresh one"
    )
    still_absent = [f for f in rotation_fields if f in after_secret]
    assert still_absent == [], (
        f"writing a new secret VERSION is not rotation: the rotation fields must still be absent, "
        f"but DescribeSecret now returns {still_absent!r}"
    )

    # the terminal read is at the OTHER service: a hand-passed secret has no link RDS follows, so
    # rewriting it must leave the live cluster completely untouched
    after_cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_name)["DBClusters"][0]
    assert "MasterUserSecret" not in after_cluster, (
        f"rewriting the disconnected secret must not make RDS adopt it as a managed secret; "
        f"got {after_cluster.get('MasterUserSecret')!r}"
    )
    assert after_cluster["MasterUsername"] == cluster["MasterUsername"], (
        f"the cluster's MasterUsername must be unaffected by the unrelated secret rewrite, "
        f"{cluster['MasterUsername']!r} -> {after_cluster['MasterUsername']!r}"
    )
    assert after_cluster["Status"] == "available", (
        f"the cluster must still be available after the unrelated secret write, got "
        f"{after_cluster['Status']!r}"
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
    """Clear deletion protection if set, then delete with no final snapshot. A failed delete raises."""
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
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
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
