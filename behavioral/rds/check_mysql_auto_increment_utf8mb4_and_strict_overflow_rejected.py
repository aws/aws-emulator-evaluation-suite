"""mysql-auto-increment-utf8mb4-and-strict-overflow-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "mysql-auto-increment-utf8mb4-and-strict-overflow-rejected"
GROUP = "sql_dialect"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll(fn, pred, *, timeout_s, interval_s=10.0):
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
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_status(rds, inst_id, status, *, timeout_s=2100):
    """Poll a DB instance to ``status`` and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == status,
        timeout_s=timeout_s,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for {status!r}"
    assert inst["DBInstanceStatus"] == status, (
        f"DB instance {inst_id} did not reach {status!r} within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, timeout_s=1500):
    """Delete an instance with no final snapshot and wait until it is gone; raises otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            # Already deleting, or still creating/modifying/stopping: retry until deletable.
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            inst = _instance(rds, inst_id)
            if inst is not None and inst.get("DBInstanceStatus") == "deleting":
                break
        time.sleep(10)
    gone = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=max(60.0, deadline - time.monotonic()),
        interval_s=15,
    )
    if gone is not None:
        raise RuntimeError(f"DB instance {inst_id} still present {timeout_s}s after delete")


def _retry_delete(delete, busy_codes, gone_codes, *, timeout_s=1500.0, interval_s=15.0):
    """Run delete() until it succeeds; retry busy codes, return on gone codes, raise otherwise."""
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


def _open_sg(ctx, port):
    """A security group in the shared network admitting only the in-VPC runner on TCP ``port``."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",),
    ))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _subnet_group(ctx, rds):
    """A DB subnet group over the shared private subnets, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
        ("DBSubnetGroupNotFoundFault",),
    ))
    return name


def _default_version(rds, engine):
    """The region's default engine version for ``engine`` and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine} engine version is orderable in this region"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _create_instance(ctx, rds, engine, port, *, instance_class="db.t3.micro", **extra):
    """Create an instance in the shared private subnets; returns (id, describe)."""
    version, _ = _default_version(rds, engine)
    sg_id = _open_sg(ctx, port)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=instance_class,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        **extra,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    return inst_id, _wait_status(rds, inst_id, "available")


def _dial(ctx, inst):
    """The (host, port) the check's driver connects to for an instance's published endpoint."""
    port = inst["Endpoint"]["Port"]
    assert isinstance(port, int) and 0 < port < 65536, f"endpoint port {port!r} is not a port"
    return ctx.endpoint_host(inst["Endpoint"]["Address"], port)


def _pymysql():
    try:
        import pymysql
    except ImportError as exc:
        raise RequiredToolMissing(["pymysql"]) from exc
    return pymysql


def _my_connect(host, port, *, connect_timeout=15):
    """One autocommit pymysql connection to the instance's database, utf8mb4 on the wire."""
    pymysql = _pymysql()
    return pymysql.connect(
        host=host, port=int(port), user=_USER, password=_PASS, database=_DB,
        connect_timeout=connect_timeout, autocommit=True, charset="utf8mb4",
    )


def _my_connect_retry(host, port, *, budget_s=420):
    """_my_connect, retried while a just-available endpoint still refuses connections."""
    pymysql = _pymysql()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _my_connect(host, port)
        except pymysql.err.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a mysql connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}"
                ) from exc
            time.sleep(5)


def _rows(conn, sql, params=None):
    """Execute one statement; its rows as tuples ([] when it returns no result set)."""
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _my_error(conn, sql, params=None):
    """(MySQL error number, message) of the error ``sql`` raises; AssertionError on success."""
    pymysql = _pymysql()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1]
    raise AssertionError(f"expected the engine to refuse {sql!r}, but it succeeded")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """AUTO_INCREMENT ids match LAST_INSERT_ID() and are never reused, strict mode refuses an
    over-long string with 1406 and writes nothing (non-strict truncates with 1265), and a
    4-byte character round-trips through utf8mb4.
    Reference: https://dev.mysql.com/doc/refman/8.0/en/sql-mode.html#sql-mode-strict
    """
    rds = ctx.client("rds")
    _, inst = _create_instance(ctx, rds, "mysql", 3306)
    host, port = _dial(ctx, inst)
    conn = _my_connect_retry(host, port)
    try:
        _rows(conn, "CREATE TABLE sim2real_ai (id INT AUTO_INCREMENT PRIMARY KEY, "
                    "name VARCHAR(5) NOT NULL, note VARCHAR(10)) "
                    "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")

        # --- AUTO_INCREMENT and LAST_INSERT_ID().
        _rows(conn, "INSERT INTO sim2real_ai (name) VALUES ('a')")
        assert _rows(conn, "SELECT LAST_INSERT_ID()") == [(1,)], "the first id must be 1"
        _rows(conn, "INSERT INTO sim2real_ai (name) VALUES ('b'), ('c'), ('d')")
        got = _rows(conn, "SELECT LAST_INSERT_ID()")
        assert got == [(2,)], (
            f"after a multi-row insert LAST_INSERT_ID() is the FIRST generated id (2): {got!r}"
        )
        _rows(conn, "INSERT INTO sim2real_ai (id, name) VALUES (100, 'e')")
        got = _rows(conn, "SELECT LAST_INSERT_ID()")
        assert got == [(2,)], f"an explicit id does not change LAST_INSERT_ID(): {got!r}"
        _rows(conn, "INSERT INTO sim2real_ai (name) VALUES ('f')")
        assert _rows(conn, "SELECT LAST_INSERT_ID()") == [(101,)], "the counter continues past 100"
        _rows(conn, "DELETE FROM sim2real_ai WHERE id = 101")
        _rows(conn, "INSERT INTO sim2real_ai (name) VALUES ('g')")
        got = _rows(conn, "SELECT id, name FROM sim2real_ai ORDER BY id")
        assert got == [(1, "a"), (2, "b"), (3, "c"), (4, "d"), (100, "e"), (102, "g")], (
            f"a deleted AUTO_INCREMENT id is not reused: {got!r}"
        )

        # --- strict mode refuses an over-long value; nothing is written.
        _rows(conn, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES'")
        code, msg = _my_error(conn, "INSERT INTO sim2real_ai (name) VALUES ('abcdefgh')")
        assert (code, msg) == (1406, "Data too long for column 'name' at row 1"), (
            f"strict mode must refuse a 8-char value in VARCHAR(5) with 1406: {(code, msg)!r}"
        )
        got = _rows(conn, "SELECT count(*) FROM sim2real_ai WHERE name LIKE 'abc%'")
        assert got == [(0,)], f"the refused insert must leave no row: {got!r}"

        # --- positive control: without strict mode the same insert is truncated with 1265.
        _rows(conn, "SET SESSION sql_mode = ''")
        _rows(conn, "INSERT INTO sim2real_ai (name) VALUES ('abcdefgh')")
        warnings = _rows(conn, "SHOW WARNINGS")
        assert [(w[0], w[1]) for w in warnings] == [("Warning", 1265)], (
            f"non-strict truncation must raise exactly warning 1265: {warnings!r}"
        )
        got = _rows(conn, "SELECT name FROM sim2real_ai WHERE id = LAST_INSERT_ID()")
        assert got == [("abcde",)], f"non-strict mode stores the value truncated to 5 chars: {got!r}"
        _rows(conn, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES'")

        # --- utf8mb4: a 4-byte character round-trips byte-exact.
        emoji = "\U0001F600x"
        _rows(conn, "INSERT INTO sim2real_ai (name, note) VALUES ('u', %s)", (emoji,))
        got = _rows(conn, "SELECT note, CHAR_LENGTH(note), LENGTH(note), HEX(note) "
                          "FROM sim2real_ai WHERE name = 'u'")
        assert got == [(emoji, 2, 5, "F09F988078")], (
            f"a 4-byte character must round-trip through utf8mb4 as F09F9880: {got!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
