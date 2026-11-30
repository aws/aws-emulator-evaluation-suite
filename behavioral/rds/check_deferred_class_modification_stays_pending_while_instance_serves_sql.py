"""deferred-class-modification-stays-pending-while-instance-serves-sql."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "deferred-class-modification-stays-pending-while-instance-serves-sql"
GROUP = "instance_lifecycle"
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


def _psycopg():
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
    return psycopg


def _pg_connect(host, port, *, connect_timeout=15):
    """One autocommit psycopg connection to the instance's database."""
    psycopg = _psycopg()
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS, dbname=_DB,
        connect_timeout=connect_timeout,
    )
    conn.autocommit = True
    return conn


def _pg_connect_retry(host, port, *, budget_s=420):
    """_pg_connect, retried while a just-available endpoint still refuses connections."""
    psycopg = _psycopg()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _pg_connect(host, port)
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a postgres connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}"
                ) from exc
            time.sleep(5)


def _rows(conn, sql, params=None):
    """Execute one statement; its rows as tuples ([] when it returns no result set)."""
    cur = conn.execute(sql, params)
    return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _pg_error(conn, sql):
    """(SQLSTATE, primary message) of the error ``sql`` raises; AssertionError if it succeeds."""
    psycopg = _psycopg()
    try:
        conn.execute(sql)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"expected the engine to refuse {sql!r}, but it succeeded")


_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A class change with ApplyImmediately=False is only listed in PendingModifiedValues; the
    instance keeps its class, stays available and serves the same rows over SQL.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.DBInstance.Modifying.html
    """
    import datetime as dt

    day = _DAYS[(dt.datetime.now(dt.timezone.utc).weekday() + 3) % 7]
    window = f"{day}:10:00-{day}:10:30"
    rds = ctx.client("rds")
    inst_id, inst = _create_instance(
        ctx, rds, "postgres", 5432, PreferredMaintenanceWindow=window
    )
    assert inst["PreferredMaintenanceWindow"] == window, (
        f"the maintenance window must be the one requested: {inst['PreferredMaintenanceWindow']!r}"
    )
    assert inst["DBInstanceClass"] == "db.t3.micro", inst["DBInstanceClass"]
    host, port = _dial(ctx, inst)
    conn = _pg_connect_retry(host, port)
    try:
        _rows(conn, "CREATE TABLE sim2real_pending (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _rows(conn, "INSERT INTO sim2real_pending VALUES (1, 'before-modify')")
        started = _rows(conn, "SELECT pg_postmaster_start_time()")
    finally:
        conn.close()

    resp = rds.modify_db_instance(
        DBInstanceIdentifier=inst_id, DBInstanceClass="db.t3.small", ApplyImmediately=False
    )["DBInstance"]
    assert resp["DBInstanceClass"] == "db.t3.micro", (
        f"the modify response must still report the current class: {resp['DBInstanceClass']!r}"
    )
    assert resp.get("PendingModifiedValues", {}).get("DBInstanceClass") == "db.t3.small", (
        f"the deferred class must be pending: {resp.get('PendingModifiedValues')!r}"
    )

    now = _wait_status(rds, inst_id, "available", timeout_s=600)
    assert now["DBInstanceClass"] == "db.t3.micro", (
        f"a deferred class change must not be applied before the window: {now['DBInstanceClass']!r}"
    )
    assert now.get("PendingModifiedValues") == {"DBInstanceClass": "db.t3.small"}, (
        f"PendingModifiedValues must hold exactly the deferred class: {now.get('PendingModifiedValues')!r}"
    )

    conn = _pg_connect_retry(host, port)
    try:
        rows = _rows(conn, "SELECT id, val FROM sim2real_pending ORDER BY id")
        assert rows == [(1, "before-modify")], f"the instance must keep serving its rows: {rows!r}"
        _rows(conn, "INSERT INTO sim2real_pending VALUES (2, 'after-modify')")
        assert _rows(conn, "SELECT count(*) FROM sim2real_pending") == [(2,)], "write after modify"
        restarted = _rows(conn, "SELECT pg_postmaster_start_time()")
        assert restarted == started, (
            "a deferred modification must not restart the engine: postmaster start time moved "
            f"from {started!r} to {restarted!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
