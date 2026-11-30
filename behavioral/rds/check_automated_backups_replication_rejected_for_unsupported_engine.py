"""automated-backups-replication-rejected-for-unsupported-engine."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-backups-replication-rejected-for-unsupported-engine"
GROUP = "instance_lifecycle"
SERVICES = ["rds"]


def _expect_error(fn, code, message):
    """Call fn(); assert its ClientError is exactly (code, message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        actual = (exc.response.get("Error", {}).get("Code"), exc.response.get("Error", {}).get("Message"))
        assert actual == (code, message), f"expected {(code, message)!r}, got {actual!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded with {result!r}")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_instance_available(ctx, rds, instance_id, cap_s=1800) -> dict:
    """Poll DescribeDBInstances until the instance is 'available'; return its description."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    last = None
    while time.monotonic() < deadline:
        last = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        if last["DBInstanceStatus"] == "available":
            return last
        time.sleep(2)
    if _budget_spent(ctx):
        raise TimeoutError(f"run budget ended before {instance_id} became available")
    raise AssertionError(f"DB instance {instance_id} never became available; last: {last!r}")


def _delete_instance(rds, instance_id, timeout_s=1800) -> None:
    """Teardown: delete the instance once it accepts the delete, then wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
        time.sleep(15)
    _wait_instance_gone(rds, instance_id)


def _delete_cluster(rds, cluster_id) -> None:
    """Teardown: delete the cluster; only an already-gone cluster is tolerated."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBClusterNotFoundFault":
            raise


def _wait_instance_gone(rds, instance_id, timeout_s=1200) -> None:
    """Poll until DescribeDBInstances answers DBInstanceNotFound for ``instance_id``."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            rds.describe_db_instances(DBInstanceIdentifier=instance_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"DB instance {instance_id} still present after {timeout_s}s")


def _network_db_subnet_group(ctx, rds) -> str:
    """A DB subnet group over the run's own network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-behav-rds-sg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
    )

    def _delete_when_released():
        deadline = time.monotonic() + 1500.0
        while True:
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code not in ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"):
                    raise
                if time.monotonic() >= deadline:
                    raise
            time.sleep(15)

    ctx.on_cleanup(_delete_when_released)
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an available DocumentDB-engine DB instance, StartDBInstanceAutomatedBackupsReplication
    is refused as unavailable while the same call naming an absent instance in the same Region
    reaches the instance lookup instead; Stop is refused as not replicating.
    """
    rds = ctx.client("rds")

    subnet_group = _network_db_subnet_group(ctx, rds)

    cluster_id = ctx.unique_name("sim2real-behav-rds-cl-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="docdb",
        MasterUsername="clusteradmin",
        MasterUserPassword="Example-Passw0rd-4815-x",
        BackupRetentionPeriod=1,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cluster_id))

    instance_id = ctx.unique_name("sim2real-behav-rds-in-")
    created = rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBInstanceClass="db.t3.medium",
        Engine="docdb",
        DBClusterIdentifier=cluster_id,
    )
    instance_arn = created["DBInstance"]["DBInstanceArn"]
    ctx.on_cleanup(lambda: _delete_instance(rds, instance_id))

    ready = _wait_instance_available(ctx, rds, instance_id)
    assert ready["Engine"] == "docdb", f"expected engine docdb, got {ready['Engine']!r}"

    # Control: the same Region accepts the call far enough to look the source up, so the
    # refusal below is about the instance named, not a Region-wide absence of the feature.
    absent_id = ctx.unique_name("sim2real-behav-rds-absent-")
    _expect_error(
        lambda: rds.start_db_instance_automated_backups_replication(
            SourceDBInstanceArn=f"arn:aws:rds:{ctx.region}:{ctx.account}:db:{absent_id}",
            BackupRetentionPeriod=7,
        ),
        "DBInstanceNotFound",
        f"Requested DB Instance {absent_id} not found in source region {ctx.region}",
    )

    feature_not_available = (
        "InvalidParameterValue",
        f"Feature is not available in region {ctx.region}.",
    )
    _expect_error(
        lambda: rds.start_db_instance_automated_backups_replication(
            SourceDBInstanceArn=instance_arn, BackupRetentionPeriod=7
        ),
        *feature_not_available,
    )

    not_replicating = (
        "InvalidDBInstanceState",
        f"DB Instance {instance_arn} is not replicating to the current region.",
    )
    _expect_error(
        lambda: rds.stop_db_instance_automated_backups_replication(SourceDBInstanceArn=instance_arn),
        *not_replicating,
    )

    # The refused calls leave the instance describable with its engine and ARN.
    described = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    assert described["Engine"] == "docdb", f"unexpected engine after the refusals: {described['Engine']!r}"
    assert described["DBInstanceArn"] == instance_arn, (
        f"instance ARN changed after the refusals: {described['DBInstanceArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
