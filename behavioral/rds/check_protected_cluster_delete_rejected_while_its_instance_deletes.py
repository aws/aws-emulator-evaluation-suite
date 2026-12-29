"""protected-cluster-delete-rejected-while-its-instance-deletes."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "protected-cluster-delete-rejected-while-its-instance-deletes"
GROUP = "deletion_protection"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_TAGS = [{"Key": "sim2real", "Value": "cluster-protection-scope"}]
_PROTECTED = "Cannot delete protected Cluster, please disable deletion protection and try again."


def _left(ctx, cap):
    """A poll budget no larger than cap and never past the check's remaining time."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


def _until(read, ok, *, budget_s, label):
    """Poll read() with backoff until ok(value); raise with label and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    nap = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(nap)
        nap = min(nap * 2, 20.0)


def _refusal(call):
    """(code, message) of the ClientError call() raises; an unexpected success raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _describe_cluster(rds, cid):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cid)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _describe_instance(rds, iid):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=iid)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _remove_instance(rds, iid):
    """Delete the instance, waiting out a busy state, until it no longer describes."""
    wait_s = 2.0
    for _ in range(10):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=iid)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState":
                raise
            time.sleep(wait_s)
            wait_s = min(wait_s * 2, 60.0)
    _until(lambda: _describe_instance(rds, iid), lambda i: i is None, budget_s=1500,
           label=f"deletion of {iid}")


def _remove_cluster(rds, cid):
    """Lift deletion protection if set, then delete the cluster and wait until it is gone."""
    current = _describe_cluster(rds, cid)
    if current is None:
        return
    if current.get("DeletionProtection"):
        rds.modify_db_cluster(DBClusterIdentifier=cid, DeletionProtection=False, ApplyImmediately=True)
        _until(lambda: _describe_cluster(rds, cid), lambda c: c is None or not c["DeletionProtection"],
               budget_s=600, label=f"protection lifted on {cid}")
    wait_s = 2.0
    for _ in range(10):
        try:
            rds.delete_db_cluster(
                DBClusterIdentifier=cid, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault":
                raise
            time.sleep(wait_s)
            wait_s = min(wait_s * 2, 60.0)
    _until(lambda: _describe_cluster(rds, cid), lambda c: c is None, budget_s=1500,
           label=f"deletion of {cid}")


def _with_backoff(delete, busy, gone):
    """delete() retried with backoff while something still uses the resource."""
    nap = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or attempt == 9:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 60.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With deletion protection on, an Aurora cluster's instance can still be deleted, but the
    cluster itself is refused until protection is lifted; then the same delete succeeds.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_DeleteCluster.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-dp-sg-"),
        Description="sim2real aurora deletion protection, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _with_backoff(
        lambda: ec2.delete_security_group(GroupId=sg), ("DependencyViolation",), ("InvalidGroup.NotFound",)
    ))
    subnets = ctx.unique_name("sim2real-dp-sng-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real aurora deletion protection",
        SubnetIds=net.subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _with_backoff(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",),
    ))
    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {_ENGINE} version is offered in {ctx.region}"

    cluster = ctx.unique_name("sim2real-dp-cl-").lower()
    rds.create_db_cluster(
        DBClusterIdentifier=cluster,
        Engine=_ENGINE,
        EngineVersion=versions[0]["EngineVersion"],
        MasterUsername="guardadmin",
        MasterUserPassword="Sim2RealGuard-" + ctx.unique_name("k")[-10:],
        DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[sg],
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_cluster(rds, cluster))
    member = ctx.unique_name("sim2real-dp-in-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=member,
        DBClusterIdentifier=cluster,
        Engine=_ENGINE,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_instance(rds, member))
    _until(lambda: _describe_instance(rds, member), lambda i: i and i["DBInstanceStatus"] == "available",
           budget_s=_left(ctx, 1200), label=f"instance {member} available")
    _until(lambda: _describe_cluster(rds, cluster), lambda c: c and c["Status"] == "available",
           budget_s=_left(ctx, 600), label=f"cluster {cluster} available")

    rds.modify_db_cluster(DBClusterIdentifier=cluster, DeletionProtection=True, ApplyImmediately=True)
    guarded = _until(lambda: _describe_cluster(rds, cluster),
                     lambda c: c["DeletionProtection"] is True and c["Status"] == "available",
                     budget_s=_left(ctx, 600), label=f"protection on {cluster}")
    assert [m["DBInstanceIdentifier"] for m in guarded["DBClusterMembers"]] == [member], (
        f"protected cluster members are {guarded['DBClusterMembers']!r}, expected only {member!r}"
    )

    gone = rds.delete_db_instance(DBInstanceIdentifier=member)["DBInstance"]
    assert gone["DBInstanceIdentifier"] == member, (
        f"deleting the member of a protected cluster answered for {gone['DBInstanceIdentifier']!r}"
    )
    _until(lambda: _describe_instance(rds, member), lambda i: i is None,
           budget_s=_left(ctx, 1200), label=f"member {member} deleted")
    code, msg = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=member))
    assert (code, msg) == ("DBInstanceNotFound", f"DBInstance {member} not found."), (
        f"the deleted member described as {(code, msg)!r}"
    )
    emptied = _until(lambda: _describe_cluster(rds, cluster),
                     lambda c: c["DBClusterMembers"] == [] and c["Status"] == "available",
                     budget_s=_left(ctx, 600), label=f"{cluster} without members")
    assert emptied["DeletionProtection"] is True, (
        f"deleting the member changed the cluster's protection to {emptied['DeletionProtection']!r}"
    )

    code, msg = _refusal(lambda: rds.delete_db_cluster(
        DBClusterIdentifier=cluster, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    ))
    assert (code, msg) == ("InvalidParameterCombination", _PROTECTED), (
        f"deleting the protected cluster gave {(code, msg)!r}, expected InvalidParameterCombination {_PROTECTED!r}"
    )
    still = _describe_cluster(rds, cluster)
    assert still is not None and still["Status"] == "available", (
        f"the refused delete must leave the cluster available, read {None if still is None else still['Status']!r}"
    )

    rds.modify_db_cluster(DBClusterIdentifier=cluster, DeletionProtection=False, ApplyImmediately=True)
    _until(lambda: _describe_cluster(rds, cluster),
           lambda c: c["DeletionProtection"] is False and c["Status"] == "available",
           budget_s=_left(ctx, 600), label=f"protection off on {cluster}")
    accepted = rds.delete_db_cluster(
        DBClusterIdentifier=cluster, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )["DBCluster"]
    assert accepted["DBClusterIdentifier"] == cluster, (
        f"the unprotected delete answered for {accepted['DBClusterIdentifier']!r}"
    )
    _until(lambda: _describe_cluster(rds, cluster), lambda c: c is None,
           budget_s=_left(ctx, 1200), label=f"cluster {cluster} deleted")
    code, msg = _refusal(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster))
    assert (code, msg) == ("DBClusterNotFoundFault", f"DBCluster {cluster} not found."), (
        f"the deleted cluster described as {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
