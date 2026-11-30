"""concurrent-sql-increment-loses-no-update."""

from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-sql-increment-loses-no-update"
GROUP = 'concurrency'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_ctr"
_WORKERS = 4
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "concurrent-sql-increment"},
]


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


def _wait_instance_available(rds, inst_id, *, timeout_s=1200):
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
    """Delete an instance with no final snapshot, retrying while it is in a state that refuses
    the delete, optionally waiting until it is gone so its security group can be released."""
    deadline = time.monotonic() + max(wait_s, 300)
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id,
                SkipFinalSnapshot=True,
                DeleteAutomatedBackups=True,
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"db instance {inst_id} still {left.get('DBInstanceStatus')!r} after {wait_s}s"
            )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying while a deleting DB instance still holds it."""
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


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region.

    Paginated and asserted on membership (behavioral rule 4): a hardcoded db.t3.micro is a
    capacity gamble that breaks the first time a major engine version drops the class.
    """
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _pg_connect(host, port, dbname, *, user=_USER, password=_PASS, **kw):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=user, password=password,
        dbname=dbname, connect_timeout=30, **kw,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, *, budget_s=420, **kw):
    """_pg_connect with retry: a just-available endpoint refuses connections briefly.

    A connection that never succeeds fails the check: a provisioned but unconnectable instance
    is the failure this check catches.
    """
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, **kw)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
                    f"{budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Four concurrent autocommit sessions each running UPDATE n = n + 1 leave exactly one row
    with n = 4: the engine serialises row updates and loses none, whatever the interleaving."""
    rds = ctx.client("rds")
    engine = "postgres"
    ver = _default_engine_version(rds, engine)
    version = ver["EngineVersion"]
    klass = _orderable_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=1200))

    inst = _wait_instance_available(rds, inst_id)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

    setup = _pg_connect_with_retry(addr_dial, port_dial, _DB)
    try:
        _sql_rows(setup, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, n INT NOT NULL)")
        _sql_rows(setup, f"INSERT INTO {_TABLE} (id, n) VALUES (1, 0)")
        assert _sql_rows(setup, f"SELECT n FROM {_TABLE} WHERE id = 1") == [(0,)], (
            "the counter row must start at 0, otherwise the increment assertion below is vacuous"
        )
    finally:
        setup.close()

    # Four INDEPENDENT sessions — one connection per worker, so the increments really are
    # concurrent rather than serialised by a shared connection's lock.
    conns = []
    try:
        for _ in range(_WORKERS):
            conns.append(_pg_connect_with_retry(addr_dial, port_dial, _DB, budget_s=120))
        assert len(conns) == _WORKERS, f"expected {_WORKERS} live sessions, got {len(conns)!r}"

        errors: list[str] = []

        def _bump(conn):
            try:
                _sql_rows(conn, f"UPDATE {_TABLE} SET n = n + 1 WHERE id = 1")
            except Exception as exc:  # noqa: BLE001 — collected and asserted on below
                errors.append(f"{type(exc).__name__}: {exc}")

        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            list(pool.map(_bump, conns))

        assert errors == [], f"a concurrent UPDATE failed outright: {errors!r}"
    finally:
        for conn in conns:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass

    verify = _pg_connect_with_retry(addr_dial, port_dial, _DB, budget_s=120)
    try:
        rows = _sql_rows(verify, f"SELECT id, n FROM {_TABLE} ORDER BY id")
        assert rows == [(1, _WORKERS)], (
            f"lost update: {_WORKERS} independently committed increments of the same row must "
            f"leave exactly one row at n == {_WORKERS}; the table holds {rows!r}"
        )
        count = _sql_rows(verify, f"SELECT count(*) FROM {_TABLE}")
        assert count == [(1,)], (
            f"the concurrent updates must not duplicate the row they contended for; the table "
            f"now holds {count!r} rows"
        )
    finally:
        verify.close()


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=300.0, interval_s=2.0,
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
