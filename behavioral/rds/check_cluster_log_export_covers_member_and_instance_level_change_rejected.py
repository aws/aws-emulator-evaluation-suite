"""cluster-log-export-covers-member-and-instance-level-change-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-log-export-covers-member-and-instance-level-change-rejected"
GROUP = "logging"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_SCALING = {"MinCapacity": 0.5, "MaxCapacity": 1.0}
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _budget(ctx, keep_s: float) -> float:
    """Seconds one wait may spend: the runner's remaining time less ``keep_s``, at least 60."""
    left = ctx.time_left()
    return 1500.0 if left is None else max(60.0, left - keep_s)


def _wait_for(read, ok, limit_s: float, label: str):
    """Poll ``read()`` until ``ok`` holds for its value; back off from 2 s; raise at the limit."""
    stop = time.monotonic() + limit_s
    nap = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() + nap > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)


def _read_cluster(rds, ident: str):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _read_instance(rds, ident: str):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _refusal(call):
    """``(code, message)`` of the refused ``call``; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_instance(ctx, rds, ident: str) -> None:
    """Delete one cluster member with no snapshot and wait until no describe finds it."""
    for attempt in range(10):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or attempt == 9:
                raise
        # An instance mid-create or mid-modify refuses the delete until it settles.
        _wait_for(lambda: _read_instance(rds, ident),
                  lambda i: i is None or i["DBInstanceStatus"] in ("available", "failed"),
                  _budget(ctx, 600), f"instance {ident} settled before delete")
    _wait_for(lambda: _read_instance(rds, ident), lambda i: i is None,
              _budget(ctx, 300), f"instance {ident} deleted")


def _remove_cluster(ctx, rds, ident: str) -> None:
    """Delete a cluster with no final snapshot or retained backups and wait until it is gone."""
    for attempt in range(10):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True,
                                  DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or attempt == 9:
                raise
        _wait_for(lambda: _read_cluster(rds, ident),
                  lambda c: c is None or c["Status"] == "available",
                  _budget(ctx, 300), f"cluster {ident} settled before delete")
    _wait_for(lambda: _read_cluster(rds, ident), lambda c: c is None,
              _budget(ctx, 120), f"cluster {ident} deleted")


def _remove_subnet_group(rds, name: str) -> None:
    nap = 2.0
    for attempt in range(8):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 30.0)


def _drop_log_groups(logs, prefix: str) -> None:
    """Delete every log group the cluster's exports created, until three reads in a row find none."""
    stop = time.monotonic() + 180.0
    clean = 0
    while clean < 3:
        found = [g["logGroupName"] for g in
                 logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
        if found:
            clean = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log groups under {prefix} kept reappearing: {found!r}")
            time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Log exports set on an Aurora cluster show on its member instance too, and a log-export
    change sent to the member instance itself is refused, leaving the cluster's setting intact.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Integrating.CloudWatch.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html
    """
    rds = ctx.client("rds")
    logs = ctx.client("logs")
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"need two subnets for a subnet group, have {net.subnet_ids!r}"

    subnet_group = ctx.unique_name("sim2real-logexp-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnet_group,
                               DBSubnetGroupDescription="sim2real cluster log export",
                               SubnetIds=net.subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, subnet_group))

    default = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert default, f"no default {_ENGINE} engine version in {ctx.region}"

    cluster = ctx.unique_name("sim2real-logexp-cl-").lower()
    member = ctx.unique_name("sim2real-logexp-db-").lower()
    # Registered before the cluster exists, so it runs after the cluster's delete.
    ctx.on_cleanup(lambda: _drop_log_groups(logs, f"/aws/rds/cluster/{cluster}/"))
    rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine=_ENGINE, EngineVersion=default[0]["EngineVersion"],
        MasterUsername="logowner", MasterUserPassword=uuid.uuid4().hex,
        BackupRetentionPeriod=1, StorageEncrypted=False, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[net.security_group_id], ServerlessV2ScalingConfiguration=_SCALING,
        DeletionProtection=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rds, cluster))
    rds.create_db_instance(
        DBInstanceIdentifier=member, DBClusterIdentifier=cluster, Engine=_ENGINE,
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _remove_instance(ctx, rds, member))

    first = _wait_for(lambda: _read_instance(rds, member),
                      lambda i: i is not None and i["DBInstanceStatus"] == "available",
                      _budget(ctx, 900), f"instance {member} available")
    assert first.get("EnabledCloudwatchLogsExports", []) == [], (
        f"the new member already exports {first['EnabledCloudwatchLogsExports']!r}"
    )

    rds.modify_db_cluster(DBClusterIdentifier=cluster, ApplyImmediately=True,
                          CloudwatchLogsExportConfiguration={"EnableLogTypes": ["error"]})
    settled = _wait_for(lambda: _read_cluster(rds, cluster),
                        lambda c: c is not None and c["Status"] == "available"
                        and c.get("EnabledCloudwatchLogsExports") == ["error"],
                        _budget(ctx, 700), f"cluster {cluster} exporting the error log")
    assert settled["EnabledCloudwatchLogsExports"] == ["error"], (
        f"cluster exports {settled['EnabledCloudwatchLogsExports']!r}, expected ['error']"
    )
    # The member applies the cluster's export itself and is briefly not available while it does.
    shown = _wait_for(lambda: _read_instance(rds, member),
                      lambda i: i is not None and i["DBInstanceStatus"] == "available"
                      and i.get("EnabledCloudwatchLogsExports") == ["error"],
                      _budget(ctx, 600), f"member {member} available with the cluster's export")
    assert shown["DBClusterIdentifier"] == cluster, (
        f"member reports cluster {shown.get('DBClusterIdentifier')!r}, expected {cluster!r}"
    )

    got = _refusal(lambda: rds.modify_db_instance(
        DBInstanceIdentifier=member, ApplyImmediately=True,
        CloudwatchLogsExportConfiguration={"EnableLogTypes": ["slowquery"]},
    ))
    assert got == (
        "InvalidParameterCombination",
        "You cannot configure CloudWatch Logs exports on individual cluster member instances. "
        "Modify the cluster configuration instead.",
    ), f"ModifyDBInstance log-export change on an Aurora member answered {got!r}"

    after_cluster = _read_cluster(rds, cluster)
    after_member = _read_instance(rds, member)
    assert after_cluster["EnabledCloudwatchLogsExports"] == ["error"], (
        f"the refused member change altered the cluster exports to "
        f"{after_cluster['EnabledCloudwatchLogsExports']!r}"
    )
    assert after_member.get("EnabledCloudwatchLogsExports") == ["error"], (
        f"the refused member change altered the member exports to "
        f"{after_member.get('EnabledCloudwatchLogsExports')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
