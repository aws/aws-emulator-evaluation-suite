"""mysql-enum-column-stores-members-and-rejects-others."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-enum-column-stores-members-and-rejects-others"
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


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """On RDS for MySQL an ENUM column stores its declared members. In strict SQL mode an out-of-
    list value is refused with error 1265; in RDS's default non-strict mode the same insert is
    accepted and truncated to the empty string with a 1265 warning instead.
    """
    rds = ctx.client("rds")
    host, port = _sql_instance(ctx, rds, "mysql", 3306)
    conn = _my_session(host, port)
    try:
        import pymysql

        _rows(conn, "CREATE TABLE sim2real_status (id INT PRIMARY KEY, s ENUM('new','done') NOT NULL)")
        _rows(conn, "INSERT INTO sim2real_status VALUES (1, 'new'), (2, 'done')")

        _rows(conn, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES'")
        try:
            _exec(conn, "INSERT INTO sim2real_status VALUES (3, 'lost')")
        except pymysql.err.MySQLError as exc:
            code = exc.args[0]
        else:
            raise AssertionError("strict mode accepted an ENUM value outside the list")
        assert code == 1265, f"strict mode gave error {code!r} for an out-of-list ENUM value, not 1265"
        rows = _rows(conn, "SELECT id, s FROM sim2real_status ORDER BY id")
        assert rows == [(1, "new"), (2, "done")], f"the refused insert must leave no row: {rows!r}"

        # --- positive control: the default (non-strict) session accepts the same insert, truncated.
        _rows(conn, "SET SESSION sql_mode = ''")
        _rows(conn, "INSERT INTO sim2real_status VALUES (3, 'lost')")
        warnings = _rows(conn, "SHOW WARNINGS")
        assert [(w[0], w[1]) for w in warnings] == [("Warning", 1265)], (
            f"non-strict mode must raise exactly warning 1265 for an out-of-list ENUM value: {warnings!r}"
        )
        rows = _rows(conn, "SELECT id, s FROM sim2real_status ORDER BY id")
        assert rows == [(1, "new"), (2, "done"), (3, "")], (
            f"non-strict mode stores an out-of-list ENUM value as the empty string: {rows!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
