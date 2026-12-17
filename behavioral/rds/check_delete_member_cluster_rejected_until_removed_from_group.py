"""delete-member-cluster-rejected-until-removed-from-group."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-member-cluster-rejected-until-removed-from-group"
GROUP = "cluster-groups"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_ENGINE_VERSION = "8.4.mysql_aurora.8.4.900"
# The member's maintenance window must not overlap the group's backup window.
_GROUP_BACKUP_WINDOW = "07:00-07:30"
_GROUP_MAINTENANCE_WINDOW = "sun:05:00-sun:05:30"
_CLUSTER_BACKUP_WINDOW = "08:00-08:30"
_CLUSTER_MAINTENANCE_WINDOW = "sun:10:00-sun:10:30"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _until(ctx, read, done, what: str, want: float = 1200.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + _cap(ctx, want)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _cluster(rds, name: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]


def _group(rds, name: str) -> dict:
    return rds.describe_db_cluster_groups(DBClusterGroupIdentifier=name)["DBClusterGroups"][0]


def _member_arns(group: dict) -> list[str]:
    return [m.get("DBClusterArn") for m in group.get("DBClusterGroupMembers") or []]


def _gone(fn, code: str) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _delete_cluster(ctx, rds, name: str) -> None:
    rds.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True)
    _until(ctx, lambda: _gone(lambda: _cluster(rds, name), "DBClusterNotFoundFault"),
           bool, f"cluster {name} to be deleted")


def _delete_group(ctx, rds, name: str) -> None:
    rds.delete_db_cluster_group(DBClusterGroupIdentifier=name, DeleteAutomatedBackups=True)
    _until(ctx, lambda: _gone(lambda: _group(rds, name), "DBClusterGroupNotFound"),
           bool, f"cluster group {name} to be deleted")


def _leave_group_if_member(ctx, rds, group: str, cluster_arn: str, cluster: str) -> None:
    """A cluster can't be deleted while it is a member, so a failed run removes it first."""
    try:
        current = _group(rds, group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterGroupNotFound":
            return
        raise
    if cluster_arn in _member_arns(current):
        rds.remove_db_cluster_from_db_cluster_group(
            DBClusterGroupIdentifier=group, DBClusterIdentifier=cluster)
        _until(ctx, lambda: _group(rds, group),
               lambda g: cluster_arn not in _member_arns(g) and g["Status"] == "available",
               f"cluster to leave group {group}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a DB cluster that is a member of a DB cluster group is refused with
    InvalidDBClusterStateFault and the cluster survives; once removed from the group it deletes.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/databaseclustergroups-member-clusters.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    sg_name = ctx.unique_name("sim2real-behav-cgd-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real cluster group member, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": tag_list + [{"Key": "Name", "Value": sg_name}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id {sg_id!r}"

    subnet_group = ctx.unique_name("sim2real-behav-cgd-sn-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real cluster group member",
        SubnetIds=list(net.subnet_ids), Tags=tag_list,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
                             "DBSubnetGroupNotFoundFault"))

    group_name = ctx.unique_name("sim2real-behav-cgd-").lower()
    created = rds.create_db_cluster_group(
        DBClusterGroupIdentifier=group_name, Engine=_ENGINE, BackupRetentionPeriod=1,
        PreferredBackupWindow=_GROUP_BACKUP_WINDOW,
        PreferredMaintenanceWindow=_GROUP_MAINTENANCE_WINDOW,
        DeletionProtection=False, Tags=tag_list,
    )["DBClusterGroup"]
    ctx.on_cleanup(_teardown(lambda: _delete_group(ctx, rds, group_name),
                             "DBClusterGroupNotFound"))
    arn_prefix = f"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}"
    assert re.fullmatch(rf"{arn_prefix}:cluster-group:[A-Za-z0-9-]+",
                        created["DBClusterGroupArn"]), f"group ARN {created['DBClusterGroupArn']!r}"

    cluster = ctx.unique_name("sim2real-behav-cgdm-").lower()
    made = rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine=_ENGINE, EngineVersion=_ENGINE_VERSION,
        StorageType="aurora-iopt1", MasterUsername="dbadmin",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=1,
        PreferredBackupWindow=_CLUSTER_BACKUP_WINDOW,
        PreferredMaintenanceWindow=_CLUSTER_MAINTENANCE_WINDOW,
        DeletionProtection=False, Tags=tag_list,
    )["DBCluster"]
    ctx.on_cleanup(_teardown(lambda: _delete_cluster(ctx, rds, cluster), "DBClusterNotFoundFault"))
    cluster_arn = made["DBClusterArn"]
    assert re.fullmatch(rf"{arn_prefix}:cluster:{re.escape(cluster)}", cluster_arn), (
        f"cluster ARN {cluster_arn!r}")
    resource_id = made["DbClusterResourceId"]
    assert re.fullmatch(r"cluster-[A-Z0-9]+", resource_id), f"resource id {resource_id!r}"

    _until(ctx, lambda: _group(rds, group_name), lambda g: g["Status"] == "available",
           f"group {group_name} to be available")
    _until(ctx, lambda: _cluster(rds, cluster), lambda c: c["Status"] == "available",
           f"cluster {cluster} to be available")

    rds.add_db_cluster_to_db_cluster_group(
        DBClusterGroupIdentifier=group_name, DBClusterIdentifier=cluster)
    ctx.on_cleanup(lambda: _leave_group_if_member(ctx, rds, group_name, cluster_arn, cluster))
    _until(ctx, lambda: _group(rds, group_name),
           lambda g: cluster_arn in _member_arns(g) and g["Status"] == "available",
           f"group {group_name} to list the cluster")

    refused = _error(lambda: rds.delete_db_cluster(
        DBClusterIdentifier=cluster, SkipFinalSnapshot=True))
    assert refused == (
        "InvalidDBClusterStateFault",
        f"DB cluster {resource_id} is a member of DB cluster group {group_name}. Remove it with "
        "RemoveDBClusterFromDBClusterGroup before deleting it.",
    ), f"deleting a member cluster answered {refused!r}"
    kept = _cluster(rds, cluster)
    assert kept["Status"] == "available", f"refused delete left status {kept['Status']!r}"
    assert kept.get("DBClusterGroupIdentifier") == group_name, (
        f"refused delete left group {kept.get('DBClusterGroupIdentifier')!r}")
    assert _member_arns(_group(rds, group_name)) == [cluster_arn], "group lost its member"

    rds.remove_db_cluster_from_db_cluster_group(
        DBClusterGroupIdentifier=group_name, DBClusterIdentifier=cluster)
    left = _until(ctx, lambda: _group(rds, group_name),
                  lambda g: cluster_arn not in _member_arns(g) and g["Status"] == "available",
                  f"group {group_name} to drop the cluster")
    assert _member_arns(left) == [], f"members after removal {_member_arns(left)!r}"
    _until(ctx, lambda: _cluster(rds, cluster),
           lambda c: c.get("DBClusterGroupIdentifier") is None and c["Status"] == "available",
           f"cluster {cluster} to be standalone and available")

    # The identical delete now succeeds and the cluster reads as not found.
    _delete_cluster(ctx, rds, cluster)
    _delete_group(ctx, rds, group_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
