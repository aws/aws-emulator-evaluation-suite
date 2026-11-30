"""mariadb-admin-user-lacks-super-set-global-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "mariadb-admin-user-lacks-super-set-global-rejected"
GROUP = "overly-permissive"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll(fn, pred, *, timeout_s, interval_s=2):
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
    """DescribeDBInstances for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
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
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            inst = _instance(rds, inst_id)
            if inst is not None and inst.get("DBInstanceStatus") == "deleting":
                break
        time.sleep(2)
    gone = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=max(60.0, deadline - time.monotonic()),
        interval_s=2,
    )
    if gone is not None:
        raise RuntimeError(f"DB instance {inst_id} still present {timeout_s}s after delete")


def _retry_delete(delete, busy_codes, gone_codes, *, timeout_s=1500.0, interval_s=2):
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


def _create_param_group(ctx, rds, family):
    """A custom DB parameter group so the instance can carry a dynamic variable this check
    changes through the parameter group (rather than the connection) and then observes."""
    name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=family,
        Description="sim2real admin-user-lacks-super", Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=name),
        (), ("DBParameterGroupNotFound",),
    ))
    return name


def _create_instance(ctx, rds, engine, port, *, instance_class="db.t4g.micro", **extra):
    """Create an instance in the shared private subnets; returns (id, describe)."""
    version, family = _default_version(rds, engine)
    sg_id = _open_sg(ctx, port)
    subnet_group = _subnet_group(ctx, rds)
    pg_name = _create_param_group(ctx, rds, family)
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
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        DBParameterGroupName=pg_name,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        **extra,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_status(rds, inst_id, "available")
    return inst_id, pg_name, inst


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
            time.sleep(2)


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
    """The RDS for MariaDB admin user's SET GLOBAL is refused for a dynamic variable the admin
    user does not hold SUPER for, while changing the same variable through the instance's DB
    parameter group takes effect; SET SESSION still works on the refused connection."""
    rds = ctx.client("rds")
    inst_id, pg_name, inst = _create_instance(ctx, rds, "mariadb", 3306)
    host, port = _dial(ctx, inst)
    conn = _my_connect_retry(host, port)
    try:
        grants = " ".join(r[0] for r in _rows(conn, "SHOW GRANTS FOR CURRENT_USER()"))
        privileges = grants.split(" ON *.* ", 1)[0]
        assert "SUPER" not in privileges.replace(",", " ").split(), (
            f"the admin user must not hold SUPER: {privileges!r}"
        )
        before = _rows(conn, "SELECT @@GLOBAL.sort_buffer_size")[0][0]
        code, msg = _my_error(conn, "SET GLOBAL sort_buffer_size = 1048576")
        assert (code, msg) == (
            1227,
            "Access denied; you need (at least one of) the SUPER privilege(s) for this operation",
        ), f"SET GLOBAL must be refused for the admin user: {(code, msg)!r}"
        after = _rows(conn, "SELECT @@GLOBAL.sort_buffer_size")[0][0]
        assert after == before, f"the refused SET GLOBAL changed the global: {before!r} -> {after!r}"

        # --- positive control: SET SESSION applies without SUPER.
        _rows(conn, "SET SESSION sort_buffer_size = 1048576")
        got = _rows(conn, "SELECT @@SESSION.sort_buffer_size")
        assert got == [(1048576,)], f"SET SESSION must apply to the session: {got!r}"

        # --- the parameter group changing the SAME variable takes effect on the instance.
        target = before + 65536
        rds.modify_db_parameter_group(DBParameterGroupName=pg_name, Parameters=[{
            "ParameterName": "sort_buffer_size", "ParameterValue": str(target),
            "ApplyMethod": "immediate"}])
        apply_status = _poll(
            lambda: [g.get("ParameterApplyStatus") for g in
                    (_instance(rds, inst_id) or {}).get("DBParameterGroups", [])],
            lambda s: s == ["in-sync"], timeout_s=600,
        )
        assert apply_status == ["in-sync"], (
            f"the parameter group must be in-sync on the instance within 600s; got {apply_status!r}")
        fresh = _my_connect_retry(host, port)
        try:
            applied = _poll(
                lambda: _rows(fresh, "SELECT @@GLOBAL.sort_buffer_size")[0][0],
                lambda v: v == target, timeout_s=120,
            )
            assert applied == target, (
                f"the parameter group's sort_buffer_size={target} must take effect on the "
                f"running instance; @@GLOBAL.sort_buffer_size reads {applied!r}")
        finally:
            fresh.close()
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
