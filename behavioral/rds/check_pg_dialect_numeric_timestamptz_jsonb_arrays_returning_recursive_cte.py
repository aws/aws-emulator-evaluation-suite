"""pg-dialect-numeric-timestamptz-jsonb-arrays-returning-recursive-cte."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "pg-dialect-numeric-timestamptz-jsonb-arrays-returning-recursive-cte"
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """PostgreSQL semantics for numeric, timestamptz and interval, jsonb, arrays, INSERT ...
    RETURNING and ON CONFLICT, and WITH RECURSIVE, each graded by its exact value or SQLSTATE.
    Reference: https://www.postgresql.org/docs/current/datatype-numeric.html
    """
    import datetime as dt
    from decimal import Decimal

    rds = ctx.client("rds")
    _, inst = _create_instance(ctx, rds, "postgres", 5432)
    host, port = _dial(ctx, inst)
    conn = _pg_connect_retry(host, port)
    try:
        _rows(conn, "SET TIME ZONE 'UTC'")

        # --- numeric: exact decimal arithmetic, typmod rounding, and overflow refusal.
        got = _rows(conn, "SELECT 0.1::numeric + 0.2::numeric, (1::numeric / 3)::numeric(10,4)")
        assert got == [(Decimal("0.3"), Decimal("0.3333"))], f"numeric arithmetic: {got!r}"
        got = _rows(conn, "SELECT round(2.5::numeric), round(-2.5::numeric), 7 / 2, 7 % 3")
        assert got == [(Decimal("3"), Decimal("-3"), 3, 1)], (
            f"numeric round() is half away from zero and int/int truncates: {got!r}"
        )
        code, msg = _pg_error(conn, "SELECT 12345.678::numeric(5,2)")
        assert (code, msg) == ("22003", "numeric field overflow"), (
            f"a value wider than numeric(5,2) must be refused with 22003: {(code, msg)!r}"
        )
        code, msg = _pg_error(conn, "SELECT 1 / 0")
        assert (code, msg) == ("22012", "division by zero"), f"1/0: {(code, msg)!r}"

        # --- timestamptz and interval arithmetic.
        got = _rows(conn, "SELECT '2024-01-31 00:00:00+00'::timestamptz + interval '1 month'")
        assert got == [(dt.datetime(2024, 2, 29, tzinfo=dt.timezone.utc),)], (
            f"adding one month to Jan 31 of a leap year clamps to Feb 29: {got!r}"
        )
        got = _rows(conn, "SELECT '2024-03-10 12:00+00'::timestamptz - '2024-03-09 06:00+00'::timestamptz")
        assert got == [(dt.timedelta(days=1, hours=6),)], f"timestamptz difference: {got!r}"
        got = _rows(conn, "SELECT '2024-06-01 12:00:00-07'::timestamptz::text")
        assert got == [("2024-06-01 19:00:00+00",)], (
            f"timestamptz stores the instant and renders it in the session zone: {got!r}"
        )
        got = _rows(conn, "SELECT extract(epoch FROM '1970-01-02 00:00:00+00'::timestamptz)")
        assert got and got[0][0] == 86400, f"extract(epoch): {got!r}"

        # --- jsonb: operators, containment, last-key-wins, canonical output.
        doc = """'{"a": {"b": [1, 2, 3]}, "c": "x"}'::jsonb"""
        got = _rows(conn, f"SELECT {doc} ->> 'c', {doc} -> 'a' -> 'b' ->> 1, {doc} #>> '{{a,b,2}}'")
        assert got == [("x", "2", "3")], f"jsonb ->> / -> / #>> extraction: {got!r}"
        got = _rows(conn, """SELECT '{"a":1,"b":2}'::jsonb @> '{"a":1}', '{"a":1}'::jsonb @> '{"a":1,"b":2}'""")
        assert got == [(True, False)], f"jsonb @> containment: {got!r}"
        got = _rows(conn, """SELECT '{"k":1,"k":2,"a":[true,null]}'::jsonb::text""")
        assert got == [('{"a": [true, null], "k": 2}',)], (
            f"jsonb keeps the last duplicate key and prints keys in canonical order: {got!r}"
        )
        code, msg = _pg_error(conn, "SELECT '{bad json'::jsonb")
        assert (code, msg) == ("22P02", "invalid input syntax for type json"), (
            f"malformed jsonb input: {(code, msg)!r}"
        )

        # --- arrays: 1-based subscripts, concatenation, dimensions, ANY.
        got = _rows(conn, "SELECT (ARRAY[10,20,30])[1], ARRAY[3,1,2] || 4, "
                          "array_length(ARRAY[[1,2,3],[4,5,6]], 2), 2 = ANY(ARRAY[1,2,3]), "
                          "(ARRAY[10,20,30])[4]")
        assert got == [(10, [3, 1, 2, 4], 3, True, None)], f"array semantics: {got!r}"

        # --- INSERT ... RETURNING with an identity column, and ON CONFLICT upsert.
        _rows(conn, "CREATE TABLE sim2real_dialect (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
                    "name TEXT UNIQUE NOT NULL, hits INT NOT NULL DEFAULT 0, parent INT)")
        got = _rows(conn, "INSERT INTO sim2real_dialect (name) VALUES ('root'), ('child') "
                          "RETURNING id, name, hits")
        assert got == [(1, "root", 0), (2, "child", 0)], f"INSERT ... RETURNING: {got!r}"
        got = _rows(conn, "INSERT INTO sim2real_dialect (name) VALUES ('root') "
                          "ON CONFLICT (name) DO UPDATE SET hits = sim2real_dialect.hits + 1 "
                          "RETURNING id, hits")
        assert got == [(1, 1)], f"ON CONFLICT DO UPDATE must update the existing row: {got!r}"
        code, msg = _pg_error(conn, "INSERT INTO sim2real_dialect (id, name) VALUES (9, 'forced')")
        assert (code, msg) == ("428C9", 'cannot insert a non-DEFAULT value into column "id"'), (
            f"GENERATED ALWAYS refuses an explicit id: {(code, msg)!r}"
        )
        _rows(conn, "UPDATE sim2real_dialect SET parent = 1 WHERE name = 'child'")
        _rows(conn, "INSERT INTO sim2real_dialect (name, parent) VALUES ('grandchild', 2)")

        # --- WITH RECURSIVE: a series and a tree walk.
        got = _rows(conn, "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 10) "
                          "SELECT sum(n), count(*) FROM t")
        assert got == [(55, 10)], f"recursive series 1..10: {got!r}"
        got = _rows(conn, "WITH RECURSIVE tree AS ("
                          " SELECT id, name, 0 AS depth FROM sim2real_dialect WHERE parent IS NULL"
                          " UNION ALL SELECT d.id, d.name, tree.depth + 1"
                          " FROM sim2real_dialect d JOIN tree ON d.parent = tree.id)"
                          " SELECT name, depth FROM tree ORDER BY depth")
        assert got == [("root", 0), ("child", 1), ("grandchild", 2)], f"recursive tree walk: {got!r}"

        # --- string semantics: NULL propagates through ||; length counts characters.
        got = _rows(conn, "SELECT 'abc' || NULL, length('h\u00e9llo'), octet_length('h\u00e9llo')")
        assert got == [(None, 5, 6)], f"text NULL propagation and UTF-8 lengths: {got!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
