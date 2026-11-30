"""stopped-instance-refuses-sql-and-start-keeps-rows."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "stopped-instance-refuses-sql-and-start-keeps-rows"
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


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A stopped instance refuses SQL connections; StartDBInstance brings back the same endpoint
    with the rows committed before the stop.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_StopDBInstance.html
    """
    psycopg = _psycopg()
    rds = ctx.client("rds")
    inst_id, inst = _create_instance(ctx, rds, "postgres", 5432)
    address = inst["Endpoint"]["Address"]
    host, port = _dial(ctx, inst)

    conn = _pg_connect_retry(host, port)
    try:
        _rows(conn, "CREATE TABLE sim2real_stop (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _rows(conn, "INSERT INTO sim2real_stop VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')")
        before = _rows(conn, "SELECT id, val FROM sim2real_stop ORDER BY id")
    finally:
        conn.close()
    assert before == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
        f"the running instance did not return the rows it was given: {before!r}"
    )

    rds.stop_db_instance(DBInstanceIdentifier=inst_id)
    stopped = _wait_status(rds, inst_id, "stopped", timeout_s=1800)
    assert stopped["DBInstanceStatus"] == "stopped", stopped["DBInstanceStatus"]

    # The positive control below reconnects to the same (host, port); here it must be refused.
    refusal = None
    try:
        conn = _pg_connect(host, port, connect_timeout=10)
    except psycopg.OperationalError as exc:
        refusal = exc
    else:
        served = _rows(conn, "SELECT count(*) FROM sim2real_stop")
        conn.close()
        raise AssertionError(
            f"a STOPPED instance accepted a SQL connection and answered count(*) = {served!r}"
        )
    assert isinstance(refusal, psycopg.OperationalError), (
        f"connecting to a stopped instance must fail at connect, got {refusal!r}"
    )

    rds.start_db_instance(DBInstanceIdentifier=inst_id)
    started = _wait_status(rds, inst_id, "available", timeout_s=1800)
    assert started["Endpoint"]["Address"] == address, (
        "StartDBInstance must bring back the endpoint the instance had before the stop; "
        f"the address changed (now {len(started['Endpoint']['Address'])} chars)"
    )
    assert started["Endpoint"]["Port"] == inst["Endpoint"]["Port"], (
        f"the endpoint port changed across stop/start: {started['Endpoint']['Port']!r}"
    )

    conn = _pg_connect_retry(host, port)
    try:
        after = _rows(conn, "SELECT id, val FROM sim2real_stop ORDER BY id")
        assert after == before, (
            f"rows committed before the stop must survive it; before {before!r}, after {after!r}"
        )
        _rows(conn, "INSERT INTO sim2real_stop VALUES (4, 'after-start')")
        count = _rows(conn, "SELECT count(*) FROM sim2real_stop")
        assert count == [(4,)], f"the restarted instance must accept writes; count is {count!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
