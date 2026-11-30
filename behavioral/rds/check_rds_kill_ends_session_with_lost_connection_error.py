"""rds-kill-ends-session-with-lost-connection-error."""

from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "rds-kill-ends-session-with-lost-connection-error"
GROUP = "engine_procedures"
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


def _small_class(rds, engine, version):
    """The smallest burstable class orderable for this engine version."""
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _create_instance(ctx, rds, engine, port, **extra):
    """Create an instance in the shared private subnets; returns (id, describe)."""
    version, _ = _default_version(rds, engine)
    sg_id = _open_sg(ctx, port)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version),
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
            time.sleep(2)


def _rows(conn, sql, params=None):
    """Execute one statement; its rows as tuples ([] when it returns no result set)."""
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _wait_for_processlist_state(conn, conn_id, state, *, timeout_s=15.0, interval_s=0.2):
    """Poll information_schema.PROCESSLIST until ``conn_id`` reports ``state``."""
    deadline = time.monotonic() + timeout_s
    while True:
        rows = _rows(
            conn, "SELECT STATE FROM information_schema.PROCESSLIST WHERE ID = %s", (conn_id,)
        )
        if rows and rows[0][0] == state:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"connection {conn_id} never reached PROCESSLIST state {state!r}; last {rows!r}"
            )
        time.sleep(interval_s)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """CALL mysql.rds_kill(<id>) ends another session; its in-flight query fails with the exact
    2013 'Lost connection to MySQL server during query', and an unrelated session keeps working.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/mysql_rds_kill.html
    """
    pymysql = _pymysql()
    rds = ctx.client("rds")
    _, inst = _create_instance(ctx, rds, "mysql", 3306)
    host, port = _dial(ctx, inst)
    admin = _my_connect_retry(host, port)
    victim = _my_connect_retry(host, port)
    try:
        victim_id = _rows(victim, "SELECT CONNECTION_ID()")[0][0]
        own_id = _rows(admin, "SELECT CONNECTION_ID()")[0][0]
        assert victim_id != own_id, "the victim and the killer must be two distinct sessions"

        def _run_long_query():
            try:
                with victim.cursor() as cur:
                    cur.execute("SELECT SLEEP(30)")
                    cur.fetchall()
                return "ok", None
            except pymysql.err.OperationalError as exc:
                return "error", exc.args

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_run_long_query)
            _wait_for_processlist_state(admin, victim_id, "User sleep")
            _rows(admin, f"CALL mysql.rds_kill({victim_id})")
            outcome, args = future.result(timeout=40)

        assert outcome == "error", (
            f"the victim's in-flight query must fail once killed, but it returned {outcome!r}"
        )
        assert tuple(args) == (2013, "Lost connection to MySQL server during query"), (
            f"mysql.rds_kill must end the session with exactly (2013, 'Lost connection to MySQL "
            f"server during query'): got {tuple(args)!r}"
        )

        gone = _poll(
            lambda: _rows(
                admin, "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE ID = %s",
                (victim_id,),
            ),
            lambda rows: rows == [(0,)], timeout_s=30, interval_s=2,
        )
        assert gone == [(0,)], (
            f"the killed connection must leave PROCESSLIST within 30s: {gone!r}")

        # --- positive control: the killer's own session is unaffected.
        alive = _rows(admin, "SELECT 1")
        assert alive == [(1,)], f"an unrelated session must keep working after the kill: {alive!r}"
    finally:
        admin.close()
        try:
            victim.close()
        except pymysql.err.Error:
            pass


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
