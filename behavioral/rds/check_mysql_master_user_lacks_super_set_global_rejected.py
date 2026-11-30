"""mysql-master-user-lacks-super-set-global-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "mysql-master-user-lacks-super-set-global-rejected"
GROUP = "overly-permissive"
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


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """The RDS for MySQL admin user's SET GLOBAL is refused with 1227 and leaves the value
    unchanged, while SET SESSION, mysql.rds_show_configuration and CREATE/DROP USER work.
    """
    rds = ctx.client("rds")
    _, inst = _create_instance(ctx, rds, "mysql", 3306)
    host, port = _dial(ctx, inst)
    conn = _my_connect_retry(host, port)
    try:
        grants = " ".join(r[0] for r in _rows(conn, "SHOW GRANTS FOR CURRENT_USER()"))
        privileges = grants.split(" ON *.* ", 1)[0]
        assert "SUPER" not in privileges.replace(",", " ").split(), (
            f"the master user must not hold SUPER: {privileges!r}"
        )
        before = _rows(conn, "SELECT @@GLOBAL.max_connections, @@GLOBAL.sort_buffer_size")
        code, msg = _my_error(conn, "SET GLOBAL sort_buffer_size = 1048576")
        assert (code, msg) == (
            1227,
            "Access denied; you need (at least one of) the SUPER or SYSTEM_VARIABLES_ADMIN "
            "privilege(s) for this operation",
        ), f"SET GLOBAL must be refused for the master user: {(code, msg)!r}"
        after = _rows(conn, "SELECT @@GLOBAL.max_connections, @@GLOBAL.sort_buffer_size")
        assert after == before, f"the refused SET GLOBAL changed a global: {before!r} -> {after!r}"

        # --- positive controls.
        _rows(conn, "SET SESSION sort_buffer_size = 1048576")
        got = _rows(conn, "SELECT @@SESSION.sort_buffer_size")
        assert got == [(1048576,)], f"SET SESSION must apply to the session: {got!r}"
        config = _rows(conn, "CALL mysql.rds_show_configuration")
        names = sorted(r[0] for r in config)
        assert "binlog retention hours" in names, (
            f"mysql.rds_show_configuration must report 'binlog retention hours': {names!r}"
        )
        user = ctx.unique_name("s2r_").replace("-", "_")[:24]
        _rows(conn, f"CREATE USER '{user}'@'%%' IDENTIFIED BY %s", (_PASS,))
        try:
            got = _rows(conn, "SELECT count(*) FROM mysql.user WHERE user = %s", (user,))
            assert got == [(1,)], f"the master user must be able to create a user: {got!r}"
        finally:
            _rows(conn, f"DROP USER '{user}'@'%'")
        got = _rows(conn, "SELECT count(*) FROM mysql.user WHERE user = %s", (user,))
        assert got == [(0,)], f"the dropped user must be gone: {got!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
