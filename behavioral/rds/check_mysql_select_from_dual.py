"""mysql-select-from-dual."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-select-from-dual"
GROUP = "sql"
SERVICES = ['rds']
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


def _error_code(fn) -> str:
    """The Error.Code ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _wait_cluster_available(rds, cluster_id, *, timeout_s=1500.0):
    """Poll a DB cluster to 'available' and return its describe payload."""
    cl = _poll(lambda: _cluster(rds, cluster_id),
               lambda c: c is not None and c.get("Status") == "available",
               timeout_s=timeout_s, interval_s=2)
    assert cl is not None, f"DB cluster {cluster_id} vanished while waiting for 'available'"
    assert cl["Status"] == "available", (
        f"DB cluster {cluster_id} did not reach 'available' within {timeout_s}s; "
        f"last status {cl['Status']!r}")
    return cl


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


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _sql_instance(ctx, rds, engine, port):
    """An available single-AZ instance of *engine* reachable from the runner; returns (host, port)."""
    sg_id = _open_sg(ctx, port)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine,
        EngineVersion=_default_engine_version(rds, engine), DBInstanceClass="db.t3.micro",
        AllocatedStorage=20, MasterUsername=_USER, MasterUserPassword=_PASS, DBName=_DB,
        BackupRetentionPeriod=0, PubliclyAccessible=False, VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False, Tags=_TAGS, DBSubnetGroupName=_network_db_subnet_group(ctx, rds),
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_instance_available(rds, inst_id)
    return ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))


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


def _my_session(host, port):
    """A real autocommit MySQL session as the instance's admin user."""
    import pymysql

    return _connect_with_retry(lambda: pymysql.connect(
        host=host, port=int(port), user=_USER, password=_PASS, database=_DB, connect_timeout=30,
        autocommit=True))


def _exec(conn, statement):
    """Execute one statement; return its rows as tuples ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _rows(conn, statement):
    """_exec, where the engine refusing a statement it documents is an AssertionError naming it."""
    import pymysql

    try:
        return _exec(conn, statement)
    except pymysql.err.MySQLError as exc:
        raise AssertionError(f"the engine refused {statement!r}: {exc!r}") from exc
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """On RDS for MySQL SELECT ... FROM DUAL evaluates the select list once, as MySQL documents.
    """
    rds = ctx.client("rds")
    host, port = _sql_instance(ctx, rds, "mysql", 3306)
    conn = _my_session(host, port)
    try:
        got = _rows(conn, "SELECT 1 + 1 AS two FROM DUAL")
        assert got == [(2,)], f"SELECT ... FROM DUAL returned {got!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
