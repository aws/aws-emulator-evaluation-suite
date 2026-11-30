"""cfn-aurora-cluster-endpoint-outputs-reach-the-cluster."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-aurora-cluster-endpoint-outputs-reach-the-cluster"
GROUP = "deploy"
SERVICES = ['cloudformation', 'rds']
_DB = "simparitydb"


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
        SubnetIds=ctx.network().private_subnet_ids,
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


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id), ("DependencyViolation",),
        ("InvalidGroup.NotFound",)))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _connect_with_retry(connect, *, budget_s=420.0):
    """connect() with retry: a just-available endpoint refuses connections briefly. A connection
    that never succeeds is an AssertionError, never a skip."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return connect()
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            if time.monotonic() >= deadline:
                raise AssertionError(f"could not open a SQL session within {budget_s}s: {exc!r}") from exc
            time.sleep(5)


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


def _outputs(cfn, name):
    return {o["OutputKey"]: o.get("OutputValue")
            for o in cfn.describe_stacks(StackName=name)["Stacks"][0].get("Outputs", [])}


def _physical(cfn, name, logical):
    return cfn.describe_stack_resource(StackName=name, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:e2e", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """The writer endpoint address and port a CloudFormation Aurora MySQL cluster publishes through
    GetAtt are the ones DescribeDBClusters reports, and a SQL session opened on them works.
    """
    rds = ctx.client("rds")
    cfn = ctx.client("cloudformation")
    sg_id = _open_sg(ctx, 3306)
    template = {
        "Resources": {
            "Cluster": {"Type": "AWS::RDS::DBCluster", "DeletionPolicy": "Delete", "Properties": {
                "Engine": "aurora-mysql", "MasterUsername": _USER, "MasterUserPassword": _PASS,
                "DatabaseName": _DB, "DBSubnetGroupName": _network_db_subnet_group(ctx, rds),
                "VpcSecurityGroupIds": [sg_id], "DeletionProtection": False, "Tags": _TAGS}},
            "Writer": {"Type": "AWS::RDS::DBInstance", "DeletionPolicy": "Delete", "Properties": {
                "Engine": "aurora-mysql", "DBClusterIdentifier": {"Ref": "Cluster"},
                "DBInstanceClass": "db.t3.medium", "PubliclyAccessible": False}},
        },
        "Outputs": {
            "Address": {"Value": {"Fn::GetAtt": ["Cluster", "Endpoint.Address"]}},
            "Port": {"Value": {"Fn::GetAtt": ["Cluster", "Endpoint.Port"]}},
        },
    }
    stack = ctx.unique_name("sim2real-behav-stk-")
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template), Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_stack(cfn, rds, stack))
    status = _wait_stack(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = _outputs(cfn, stack)
    cluster = _cluster(rds, _physical(cfn, stack, "Cluster"))
    assert (out["Address"], int(out["Port"])) == (cluster["Endpoint"], int(cluster["Port"])), (
        f"stack outputs publish {out['Address']}:{out['Port']} but DescribeDBClusters reports "
        f"{cluster['Endpoint']}:{cluster['Port']}")
    import pymysql

    host, port = ctx.endpoint_host(out["Address"], int(out["Port"]))
    conn = _connect_with_retry(lambda: pymysql.connect(
        host=host, port=port, user=_USER, password=_PASS, database=_DB, connect_timeout=30))
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 + 1")
        assert cur.fetchall() == ((2,),), "the writer endpoint did not compute SELECT 1 + 1"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
