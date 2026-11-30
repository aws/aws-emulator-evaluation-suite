"""engine-dialect-discriminator-query."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "engine-dialect-discriminator-query"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
# Statements that are valid in exactly one of the two dialects.
_PG_ONLY = "SELECT current_setting('server_version')"
_MYSQL_ONLY = "SELECT @@version_comment"


# ===== helpers =====


def _poll(fn, pred, *, timeout_s, interval_s=15):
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


def _wait_instance_available(rds, inst_id, *, timeout_s=2100):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Delete an instance with no final snapshot, retried while its state refuses the delete;
    optionally wait until it is gone."""
    deadline = time.monotonic() + max(wait_s, 300)
    _delete_when_released(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"db instance {inst_id} still {left.get('DBInstanceStatus')!r} after {wait_s}s"
            )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance still holds it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _open_sg(ctx, ports):
    """A shared-network security group admitting only the in-VPC runner on each of *ports*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            ctx.private_ingress(p)
            for p in ports
        ],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version, or None when the catalog is unavailable."""
    try:
        versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
            "DBEngineVersions", []
        )
    except ClientError:
        return None
    return versions[0]["EngineVersion"] if versions else None


def _sql_connect(engine, host, port, dbname):
    """Open a real SQL connection to an RDS endpoint. A missing driver raises ImportError."""
    if "postgres" in engine:
        import psycopg
        conn = psycopg.connect(
            host=host, port=int(port), user=_USER, password=_PASS,
            dbname=dbname, connect_timeout=30,
            cursor_factory=psycopg.ClientCursor,
        )
        conn.autocommit = True
        return conn
    import pymysql
    return pymysql.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        database=dbname, connect_timeout=30, autocommit=True,
    )


def _sql_connect_with_retry(engine, host, port, dbname, *, budget_s=420):
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(engine, host, port, dbname)
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to {engine} at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return list(cur.fetchall())
    finally:
        cur.close()


def _sql_error(conn, statement):
    """Execute a statement expected to fail; return the driver exception, or None."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
    except Exception as exc:  # noqa: BLE001 — the driver's own error type is what we inspect
        return exc
    finally:
        cur.close()
    return None
# ===== end helpers =====


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Postgres and mysql endpoints each accept their own dialect-only statement, reject the
    other's and report the major version the control plane advertises, so one generic SQL
    backend cannot pass for both engines."""
    rds = ctx.client("rds")

    sg_id = _open_sg(ctx, (5432, 3306))
    instances = {}
    endpoints = {}
    reported = {}
    subnet_group = _network_db_subnet_group(ctx, rds)
    for engine in ("postgres", "mysql"):
        inst_id = ctx.unique_name(f"sim2real-behav-{engine[:2]}-")
        create = {
            "DBInstanceIdentifier": inst_id,
            "Engine": engine,
            "DBInstanceClass": "db.t3.micro",
            "AllocatedStorage": 20,
            "MasterUsername": _USER,
            "MasterUserPassword": _PASS,
            "DBName": _DB,
            "BackupRetentionPeriod": 0,
            "PubliclyAccessible": False,
            "VpcSecurityGroupIds": [sg_id],
            "DeletionProtection": False,
            "Tags": _MANAGED_TAGS,
            "DBSubnetGroupName": subnet_group,
        }
        version = _default_engine_version(rds, engine)
        if version:
            create["EngineVersion"] = version
        rds.create_db_instance(**create)
        # The delete is not awaited: both instances delete in parallel and the subnet-group and
        # security-group teardowns wait until the instances release them.
        ctx.on_cleanup(lambda i=inst_id: _delete_instance(rds, i))
        instances[engine] = inst_id

    for engine, port in (("postgres", 5432), ("mysql", 3306)):
        inst = _wait_instance_available(rds, instances[engine])
        assert inst["Engine"] == engine, (
            f"DescribeDBInstances must report Engine={engine!r}, got {inst['Engine']!r}"
        )
        endpoints[engine] = (inst["Endpoint"]["Address"], inst["Endpoint"]["Port"])
        reported[engine] = inst["EngineVersion"]

    # --- (1) postgres speaks postgres and NOT mysql.
    pg_host, pg_port = endpoints["postgres"]
    pg_host_dial, pg_port_dial = ctx.endpoint_host(pg_host, int(pg_port))
    conn = _sql_connect_with_retry("postgres", pg_host_dial, pg_port_dial, _DB)
    try:
        rows = _sql_rows(conn, _PG_ONLY)
        pg_version = str(rows[0][0])
        assert pg_version, f"the postgres endpoint returned no server_version: {rows!r}"
        # --- (3) The engine's own version agrees with the control plane's claim.
        pg_major = str(reported["postgres"]).split(".")[0]
        assert pg_version.split(".")[0] == pg_major, (
            f"the postgres engine reports server_version {pg_version!r} but the control plane "
            f"advertises EngineVersion {reported['postgres']!r} — the backend is not the engine "
            "the API claims"
        )
        exc = _sql_error(conn, _MYSQL_ONLY)
        assert exc is not None, (
            f"the postgres endpoint ACCEPTED mysql-only syntax ({_MYSQL_ONLY}); it is not "
            "speaking the postgres dialect, so this endpoint is a generic SQL shim"
        )
        assert getattr(exc, "sqlstate", None) is not None, (
            "the postgres endpoint must reject the mysql statement with a postgres SQLSTATE "
            f"(a real postgres wire error), got {exc!r}"
        )
    finally:
        conn.close()

    # --- (2) mysql speaks mysql and NOT postgres.
    my_host, my_port = endpoints["mysql"]
    my_host_dial, my_port_dial = ctx.endpoint_host(my_host, int(my_port))
    conn = _sql_connect_with_retry("mysql", my_host_dial, my_port_dial, _DB)
    try:
        rows = _sql_rows(conn, _MYSQL_ONLY)
        assert rows and rows[0][0], (
            f"the mysql endpoint returned no @@version_comment: {rows!r}"
        )
        rows = _sql_rows(conn, "SELECT version()")
        my_version = str(rows[0][0])
        my_major = str(reported["mysql"]).split(".")[0]
        assert my_version.split(".")[0] == my_major, (
            f"the mysql engine reports version() {my_version!r} but the control plane advertises "
            f"EngineVersion {reported['mysql']!r} — the backend is not the engine the API claims"
        )
        exc = _sql_error(conn, _PG_ONLY)
        assert exc is not None, (
            f"the mysql endpoint ACCEPTED postgres-only syntax ({_PG_ONLY}); it is not speaking "
            "the mysql dialect, so both endpoints are served by one engine"
        )
    finally:
        conn.close()

    # --- The two endpoints must be distinct hosts, not one backend behind two records.
    assert pg_host != my_host, (
        "the postgres and mysql instances must have different endpoint addresses; both resolve "
        f"to {pg_host!r}"
    )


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=900.0, interval_s=2.0,
                          settled=None):
    """Delete, retrying while a resource that is being deleted still uses it; done on a gone code
    or once settled() holds after a busy code, other errors raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
