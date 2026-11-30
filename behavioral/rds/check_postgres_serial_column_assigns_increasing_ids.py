"""postgres-serial-column-assigns-increasing-ids."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "postgres-serial-column-assigns-increasing-ids"
GROUP = "sql"
SERVICES = ['rds']
_DB = "simparitydb"


# ---- shared setup and teardown ----
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-pgchk"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Call fn() on an interval until pred(value) holds or the deadline passes; returns the last
    value observed."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """Fetch one DB instance by identifier; None once DescribeDBInstances no longer lists it."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Wait for a DB instance's status to reach 'available', then return its description."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"DB instance {inst_id} disappeared before reaching 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} never reached 'available' inside {timeout_s}s; "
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
    """A DB subnet group spanning the run's network, removed once no instance references it."""
    name = ctx.unique_name("sim2real-pgchk-subnets-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real run network",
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
    """A security group inside the run's network that lets only the in-VPC runner reach TCP *port*."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pgchk-sg-"),
        Description="sim2real PostgreSQL data-plane access",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id), ("DependencyViolation",),
        ("InvalidGroup.NotFound",)))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's present default version, read fresh each time since AWS moves the default."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"{engine!r} has no orderable default engine version in this region"
    return versions[0]["EngineVersion"]


def _sql_instance(ctx, rds, engine, port):
    """An available single-AZ instance of *engine* reachable from the runner; returns (host, port)."""
    sg_id = _open_sg(ctx, port)
    inst_id = ctx.unique_name("sim2real-pgchk-db-")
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
    """Retry connect(): a freshly available endpoint can refuse connections for a short time, so a
    session that never succeeds within the budget raises rather than skipping the check."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return connect()
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — retried while the endpoint and its SG warm up
            if time.monotonic() >= deadline:
                raise AssertionError(f"could not open a SQL session within {budget_s}s: {exc!r}") from exc
            time.sleep(5)


def _pg_session(host, port):
    """A real autocommit PostgreSQL session as the admin user."""
    import psycopg

    return _connect_with_retry(lambda: psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS, dbname=_DB, connect_timeout=30,
        autocommit=True, cursor_factory=psycopg.ClientCursor))


def _exec(conn, statement):
    """Run one SQL statement and collect its rows; an empty list when it returns no result set."""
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
    import psycopg

    try:
        return _exec(conn, statement)
    except psycopg.Error as exc:
        raise AssertionError(f"the engine refused {statement!r}: {exc!r}") from exc


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """On RDS for PostgreSQL a SERIAL primary key assigns 1, 2, 3 to rows inserted without an id,
    and INSERT ... RETURNING reports the assigned value.
    """
    rds = ctx.client("rds")
    host, port = _sql_instance(ctx, rds, "postgres", 5432)
    conn = _pg_session(host, port)
    try:
        _rows(conn, "CREATE TABLE sim2real_orders (id serial PRIMARY KEY, item text NOT NULL)")
        first = _rows(conn, "INSERT INTO sim2real_orders (item) VALUES ('a') RETURNING id")
        assert first == [(1,)], f"the first SERIAL id returned was {first!r}"
        _rows(conn, "INSERT INTO sim2real_orders (item) VALUES ('b'), ('c')")
        ids = _rows(conn, "SELECT id, item FROM sim2real_orders ORDER BY item")
        assert ids == [(1, "a"), (2, "b"), (3, "c")], f"SERIAL ids stored: {ids!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
