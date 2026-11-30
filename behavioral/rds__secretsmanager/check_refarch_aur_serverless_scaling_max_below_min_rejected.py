"""refarch-aur-serverless-scaling-max-below-min-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-aur-serverless-scaling-max-below-min-rejected"
GROUP = "server-side"
SERVICES = ["rds"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Modifying a Serverless v2 cluster to a MaxCapacity below its MinCapacity is rejected
    InvalidParameterValue with its exact message, the live ACU range is unchanged, and a valid
    widening of the same range is then applied as the positive control.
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

    _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        timeout_s=600.0, interval_s=5.0, description=f"cluster {name} available",
    )

    error = _client_error(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=name,
        ApplyImmediately=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 4.0, "MaxCapacity": 1.0},
    ))
    assert error.get("Code") == "InvalidParameterValue", (
        f"a MaxCapacity below MinCapacity must be rejected InvalidParameterValue, got {error!r}"
    )
    expected_message = (
        "Serverless v2 minimum capacity must be less than or equal to maximum capacity"
    )
    assert error.get("Message") == expected_message, (
        f"expected the message {expected_message!r}, got {error.get('Message')!r}"
    )

    # the effect is ABSENT: the live range is exactly what it was
    still = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    assert still["ServerlessV2ScalingConfiguration"] == {"MinCapacity": 0.5, "MaxCapacity": 1.0}, (
        f"the refused modify must leave the ACU range untouched, it now reads "
        f"{still['ServerlessV2ScalingConfiguration']!r}"
    )
    assert "PendingModifiedValues" not in still or not still["PendingModifiedValues"], (
        f"the refused modify must not queue a pending change, got "
        f"{still.get('PendingModifiedValues')!r}"
    )

    # positive control, same file: the same call with the pair the right way round applies
    rds.modify_db_cluster(
        DBClusterIdentifier=name,
        ApplyImmediately=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 1.0, "MaxCapacity": 8.0},
    )
    widened = _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
        ["ServerlessV2ScalingConfiguration"],
        lambda s: s == {"MinCapacity": 1.0, "MaxCapacity": 8.0},
        timeout_s=300.0, interval_s=5.0, description=f"cluster {name} widened to 1-8 ACU",
    )
    assert widened == {"MinCapacity": 1.0, "MaxCapacity": 8.0}, (
        f"the valid widening must be applied, the range reads {widened!r}"
    )


def _client_error(fn) -> dict:
    """The AWS error dict fn() raises; raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response.get("Error", {})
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
