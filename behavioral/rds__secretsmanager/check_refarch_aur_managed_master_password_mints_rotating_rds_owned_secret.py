"""refarch-aur-managed-master-password-mints-rotating-rds-owned-secret."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-managed-master-password-mints-rotating-rds-owned-secret"
GROUP = "server-side"
SERVICES = ["rds", "secretsmanager"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster created with RDS-managed admin credentials reports an active managed secret owned by rds
    with RDS's tags, rotation enabled every 7 days and no rotation Lambda, LastRotatedDate and
    NextRotationDate set, and one version staged AWSCURRENT."""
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
        ManageMasterUserPassword=True,
        DatabaseName="appdb",
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=[{"Key": "sim2real", "Value": "refarch-aur"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))

    cluster = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available" and c.get("MasterUserSecret", {}).get("SecretStatus")
        == "active",
        timeout_s=600.0, interval_s=5.0,
        description=f"cluster {name} available with an active managed MasterUserSecret",
    )

    managed = cluster["MasterUserSecret"]
    assert set(managed) == {"SecretArn", "SecretStatus", "KmsKeyId"}, (
        f"MasterUserSecret must carry exactly the arn, the status and the key; got {managed!r}"
    )
    assert managed["SecretStatus"] == "active", (
        f"the managed secret must reach status 'active', got {managed['SecretStatus']!r}"
    )
    secret_arn = managed["SecretArn"]
    assert secret_arn.startswith(f"arn:aws:secretsmanager:{ctx.region}:"), (
        f"the managed secret must live in the cluster's region, got {secret_arn!r}"
    )
    assert managed["KmsKeyId"].startswith(f"arn:aws:kms:{ctx.region}:"), (
        f"the managed secret must report the KMS key encrypting it, got {managed['KmsKeyId']!r}"
    )
    assert managed["KmsKeyId"] != cluster.get("KmsKeyId"), (
        f"the secret's key and the cluster's storage key are different keys; both report "
        f"{managed['KmsKeyId']!r}"
    )

    # the cross-service half: the ARN resolves, and what it names is an RDS-owned rotating secret
    secret = sm.describe_secret(SecretId=secret_arn)
    assert secret["ARN"] == secret_arn, (
        f"DescribeSecret resolved {secret_arn!r} to {secret['ARN']!r}"
    )
    assert secret["Name"].startswith("rds!cluster-"), (
        f"a managed MasterUserSecret is named by RDS with an 'rds!cluster-' prefix a caller cannot "
        f"mint; got {secret['Name']!r}"
    )
    assert secret.get("OwningService") == "rds", (
        f"the secret must report OwningService 'rds', got {secret.get('OwningService')!r}"
    )
    assert secret.get("RotationEnabled") is True, (
        f"a managed MasterUserSecret must report RotationEnabled True -- this is the field the task's "
        f"audit reads to decide whether credentials rotate; got {secret.get('RotationEnabled')!r}"
    )
    rules = secret.get("RotationRules") or {}
    assert rules.get("AutomaticallyAfterDays") == 7, (
        f"RDS sets a 7-day rotation schedule on the secret it manages, got {rules!r}"
    )
    assert secret.get("LastRotatedDate") is not None, (
        f"RDS rotates the managed secret once at creation, so LastRotatedDate must be set; got "
        f"{secret.get('LastRotatedDate')!r}"
    )
    assert secret.get("NextRotationDate") is not None, (
        f"a rotating secret must report its next rotation, got {secret.get('NextRotationDate')!r}"
    )
    assert "RotationLambdaARN" not in secret, (
        f"RDS-managed rotation uses no caller-visible rotation Lambda, so RotationLambdaARN must be "
        f"absent; got {secret.get('RotationLambdaARN')!r}"
    )

    # RDS stamps its own tags on the secret, which is how ownership is discoverable from the secret
    secret_tags = {t["Key"]: t["Value"] for t in secret.get("Tags") or []}
    assert secret_tags.get("aws:secretsmanager:owningService") == "rds", (
        f"the secret must carry the owning-service tag, its tags are {secret_tags!r}"
    )
    assert secret_tags.get("aws:rds:primaryDBClusterArn") == cluster["DBClusterArn"], (
        f"the secret must be tagged with the cluster ARN that owns it: expected "
        f"{cluster['DBClusterArn']!r}, tags are {secret_tags!r}"
    )
    # exactly one version, staged AWSCURRENT
    stages = sorted(s for v in secret["VersionIdsToStages"].values() for s in v)
    assert stages == ["AWSCURRENT"], (
        f"a freshly minted managed secret has one version staged AWSCURRENT, got {stages!r}"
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
    """Delete the cluster; RDS deletes the secret it manages with it."""
    from botocore.exceptions import ClientError

    rds = ctx.client("rds")
    try:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
        if cluster.get("DeletionProtection"):
            rds.modify_db_cluster(
                DBClusterIdentifier=name, DeletionProtection=False, ApplyImmediately=True
            )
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
