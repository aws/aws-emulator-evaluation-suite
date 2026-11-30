"""cfn-instance-class-update-applies-in-place."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-instance-class-update-applies-in-place"
GROUP = "deploy"
SERVICES = ['cloudformation', 'rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cluster_id):
    """DescribeDBClusters for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}")
    return inst


def _delete_instance(rds, inst_id):
    """Best-effort teardown: delete an instance with no final snapshot, retrying busy states."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            if (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"):
                break
            time.sleep(2)
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500.0, interval_s=2)


def _delete_cluster(rds, cluster_id):
    """Best-effort teardown: delete a cluster with no final snapshot once its members are gone."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    _poll(lambda: _cluster(rds, cluster_id), lambda c: c is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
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


def _stack_status(cfn, name):
    try:
        return cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return "GONE"
        raise


def _wait_stack(cfn, name, *, timeout_s=2400.0):
    """Poll a stack out of every *_IN_PROGRESS state; returns the terminal status."""
    return _poll(lambda: _stack_status(cfn, name), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=timeout_s, interval_s=2)


def _delete_stack_databases(cfn, rds, name):
    """Delete the DB instances (read replicas first) and then the DB clusters a stack still holds."""
    left = [r for r in cfn.describe_stack_resources(StackName=name)["StackResources"]
            if r.get("PhysicalResourceId") and r["ResourceStatus"] != "DELETE_COMPLETE"]
    instances = [r["PhysicalResourceId"] for r in left if r["ResourceType"] == "AWS::RDS::DBInstance"]
    instances.sort(
        key=lambda i: not (_instance(rds, i) or {}).get("ReadReplicaSourceDBInstanceIdentifier"))
    for inst_id in instances:
        _delete_instance(rds, inst_id)
    for r in left:
        if r["ResourceType"] == "AWS::RDS::DBCluster":
            _delete_cluster(rds, r["PhysicalResourceId"])


def _delete_stack(cfn, rds, name):
    """Teardown: delete the stack and wait until it is gone. On DELETE_FAILED, delete its databases
    directly and retry once; a second failure or a timeout raises."""
    for attempt in (1, 2):
        cfn.delete_stack(StackName=name)
        status = _poll(lambda: _stack_status(cfn, name),
                       lambda s: s in ("GONE", "DELETE_COMPLETE", "DELETE_FAILED"),
                       timeout_s=1500.0, interval_s=2)
        if status in ("GONE", "DELETE_COMPLETE"):
            return
        if status != "DELETE_FAILED" or attempt == 2:
            raise AssertionError(f"stack {name} delete ended {status!r}")
        _delete_stack_databases(cfn, rds, name)


def _physical(cfn, name, logical):
    return cfn.describe_stack_resource(StackName=name, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Updating DBInstanceClass on a CloudFormation DB instance modifies the same instance to the
    new class; the stack does not report UPDATE_COMPLETE over an unchanged instance.
    """
    rds = ctx.client("rds")
    cfn = ctx.client("cloudformation")
    group = _network_db_subnet_group(ctx, rds)

    def template(klass):
        return json.dumps({"Resources": {"Db": {
            "Type": "AWS::RDS::DBInstance", "DeletionPolicy": "Delete", "Properties": {
                "Engine": "postgres", "DBInstanceClass": klass, "AllocatedStorage": "20",
                "MasterUsername": _USER, "MasterUserPassword": _PASS, "BackupRetentionPeriod": 0,
                "DBSubnetGroupName": group, "DeletionProtection": False, "PubliclyAccessible": False,
                "Tags": _TAGS}}}})

    stack = ctx.unique_name("sim2real-behav-stk-")
    cfn.create_stack(StackName=stack, TemplateBody=template("db.t3.micro"), Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_stack(cfn, rds, stack))
    status = _wait_stack(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    inst_id = _physical(cfn, stack, "Db")
    assert _instance(rds, inst_id)["DBInstanceClass"] == "db.t3.micro"
    cfn.update_stack(StackName=stack, TemplateBody=template("db.t3.small"))
    status = _wait_stack(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"update ended {status!r}"
    assert _physical(cfn, stack, "Db") == inst_id, "a class change must not replace the instance"
    inst = _wait_instance_available(rds, inst_id)
    assert inst["DBInstanceClass"] == "db.t3.small", (
        f"stack reports UPDATE_COMPLETE but {inst_id} is {inst['DBInstanceClass']!r} "
        f"(pending {inst.get('PendingModifiedValues')!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
