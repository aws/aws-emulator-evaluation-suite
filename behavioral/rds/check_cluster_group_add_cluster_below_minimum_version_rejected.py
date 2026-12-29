"""cluster-group-add-cluster-below-minimum-version-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-group-add-cluster-below-minimum-version-rejected"
GROUP = "cluster-group-membership"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_GROUP_VERSION = "8.4.mysql_aurora.8.4.900"
# The group's backup window and each member's maintenance window must not overlap.
_GROUP_BACKUP = "03:00-03:30"
_GROUP_MAINTENANCE = "sat:05:00-sat:05:30"
_CLUSTER_BACKUP = "06:00-06:30"
_CLUSTER_MAINTENANCE = "sun:08:00-sun:08:30"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real", "Value": CHECK},
]


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 120.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``, 2 s between reads at first, backing off to 20 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
        value = read()
    return value


def _group(rds, name):
    try:
        return rds.describe_db_cluster_groups(DBClusterGroupIdentifier=name)["DBClusterGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterGroupNotFound":
            return None
        raise


def _cluster(rds, name):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _cluster_arn_pattern(name: str = "[a-z][a-z0-9-]*") -> str:
    return rf"arn:aws[a-z-]*:rds:[a-z0-9-]+:\d{{12}}:cluster:{name}"


def _checked_members(group) -> list:
    """Member cluster ARNs of a described group, each asserted to be a cluster ARN."""
    for member in group.get("DBClusterGroupMembers") or []:
        arn = member.get("DBClusterArn")
        assert isinstance(arn, str) and re.fullmatch(_cluster_arn_pattern(), arn), (
            f"group member {member!r} must carry a DB cluster ARN")
    return _members(group)


def _members(group) -> list:
    return sorted(m.get("DBClusterArn") for m in (group or {}).get("DBClusterGroupMembers") or [])


def _send_until_taken(send, waiting, absent):
    """``send()`` until accepted: a ``waiting`` code backs off and resends (at most 10 tries),
    an ``absent`` code means there is nothing to undo, any other code raises."""
    pause = 2.0
    for attempt in range(10):
        try:
            send()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in absent:
                return
            if code not in waiting or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 90.0)


def _remove_cluster(rds, group, cluster, arn):
    """Take ``cluster`` out of ``group`` when a read shows it is a member; else nothing to undo."""
    if arn not in _members(_group(rds, group)):
        return
    _send_until_taken(
        lambda: rds.remove_db_cluster_from_db_cluster_group(
            DBClusterGroupIdentifier=group, DBClusterIdentifier=cluster),
        ("InvalidDBClusterGroupState", "InvalidDBClusterStateFault"),
        ("DBClusterGroupNotFound", "DBClusterNotFoundFault"))
    _poll(lambda: _group(rds, group),
          lambda g: g is None or (arn not in _members(g) and g["Status"] == "available"),
          budget_s=900, what=f"cluster {cluster} out of group {group}")


def _delete_cluster(rds, cluster):
    _send_until_taken(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster, SkipFinalSnapshot=True,
                                      DeleteAutomatedBackups=True),
        ("InvalidDBClusterStateFault",), ("DBClusterNotFoundFault",))
    _poll(lambda: _cluster(rds, cluster), lambda c: c is None, budget_s=900,
          what=f"cluster {cluster} deleted")


def _delete_group(rds, group):
    _send_until_taken(
        lambda: rds.delete_db_cluster_group(DBClusterGroupIdentifier=group,
                                            DeleteAutomatedBackups=True),
        ("InvalidDBClusterGroupState",), ("DBClusterGroupNotFound",))
    _poll(lambda: _group(rds, group), lambda g: g is None, budget_s=900,
          what=f"group {group} deleted")


def _refusal(call):
    """(code, message) of the refused call; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, but a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding an Aurora MySQL cluster on a version below the group minimum to a cluster group is
    refused with InvalidParameterValue and joins nothing; an 8.4.900 cluster then joins it.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/databaseclustergroups-gs-add-members.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/databaseclustergroups-limitations.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network(private=True)

    older = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert len(older) == 1, f"one default {_ENGINE} version expected; got {older!r}"
    old_version = older[0]["EngineVersion"]
    assert not old_version.startswith("8.4."), (
        f"the default {_ENGINE} version {old_version!r} must predate the 8.4 line")

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-cgv-sg-"),
        Description="sim2real cluster group membership, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _send_until_taken(
        lambda: ec2.delete_security_group(GroupId=sg_id), ("DependencyViolation",),
        ("InvalidGroup.NotFound",)))

    subnet_group = ctx.unique_name("sim2real-cgv-net-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real cluster group members",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _send_until_taken(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",)))

    group = ctx.unique_name("sim2real-cgv-").lower()
    rds.create_db_cluster_group(
        DBClusterGroupIdentifier=group, Engine=_ENGINE, BackupRetentionPeriod=1,
        PreferredBackupWindow=_GROUP_BACKUP, PreferredMaintenanceWindow=_GROUP_MAINTENANCE,
        DeletionProtection=False, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_group(rds, group))

    def make_cluster(prefix, version):
        name = ctx.unique_name(prefix).lower()
        made = rds.create_db_cluster(
            DBClusterIdentifier=name, Engine=_ENGINE, EngineVersion=version,
            StorageType="aurora-iopt1", MasterUsername="clusterowner",
            MasterUserPassword=secrets.token_hex(14), DBSubnetGroupName=subnet_group,
            VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=1,
            PreferredBackupWindow=_CLUSTER_BACKUP, PreferredMaintenanceWindow=_CLUSTER_MAINTENANCE,
            DeletionProtection=False, Tags=_TAGS)["DBCluster"]
        ctx.on_cleanup(lambda n=name: _delete_cluster(rds, n))
        arn = made.get("DBClusterArn")
        assert isinstance(arn, str) and re.fullmatch(_cluster_arn_pattern(re.escape(name)), arn), (
            f"CreateDBCluster must return the ARN of cluster {name!r}; got {arn!r}")
        return name, arn

    old_cluster, old_arn = make_cluster("sim2real-cgv-old-", old_version)
    new_cluster, new_arn = make_cluster("sim2real-cgv-new-", _GROUP_VERSION)

    _poll(lambda: _group(rds, group), lambda g: g and g["Status"] == "available",
          budget_s=_budget(ctx, 900), what=f"group {group} available")
    for name in (old_cluster, new_cluster):
        _poll(lambda n=name: _cluster(rds, n), lambda c: c and c["Status"] == "available",
              budget_s=_budget(ctx, 1200), what=f"cluster {name} available")

    # Registered before the add, so an add that is wrongly accepted is still undone.
    ctx.on_cleanup(lambda: _remove_cluster(rds, group, old_cluster, old_arn))
    code, message = _refusal(lambda: rds.add_db_cluster_to_db_cluster_group(
        DBClusterGroupIdentifier=group, DBClusterIdentifier=old_cluster))
    assert code == "InvalidParameterValue", (
        f"adding a {old_version!r} cluster must be refused with InvalidParameterValue; "
        f"got {code!r}: {message!r}")
    expected = (
        f"Aurora can't add the DB cluster to the cluster group because engine version "
        f"{old_version} isn't supported. Upgrade to engine version Aurora MySQL version "
        f"{_GROUP_VERSION} or higher.")
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"
    after_refusal = _group(rds, group)
    assert after_refusal is not None, f"group {group} must still exist after the refused add"
    assert _checked_members(after_refusal) == [], (
        f"the refused add must join nothing; members are {_members(after_refusal)!r}")

    rds.add_db_cluster_to_db_cluster_group(DBClusterGroupIdentifier=group,
                                           DBClusterIdentifier=new_cluster)
    ctx.on_cleanup(lambda: _remove_cluster(rds, group, new_cluster, new_arn))
    joined = _poll(lambda: _group(rds, group),
                   lambda g: g and g["Status"] == "available" and new_arn in _members(g),
                   budget_s=_budget(ctx, 900), what=f"cluster {new_cluster} in group {group}")
    assert _checked_members(joined) == [new_arn], (
        f"only the {_GROUP_VERSION} cluster may be a member; members are {_members(joined)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
