"""postgres-failed-statement-aborts-the-transaction-until-rollback-to-savepoint."""

from __future__ import annotations

import importlib.util
import secrets
import string
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "postgres-failed-statement-aborts-the-transaction-until-rollback-to-savepoint"
GROUP = "transactions"
SERVICES = ["rds"]

_ADMIN = "s2radmin"
_DB = "s2rtx"
_TABLE = "s2r_keys"
_LABELS = [{"Key": "sim2real", "Value": CHECK}]


def _deadline(want_s: float, ctx) -> float:
    """A monotonic deadline of ``want_s`` seconds, shortened to what the runner still allows."""
    left = ctx.time_left()
    if left is not None:
        want_s = max(30.0, min(want_s, left - 45.0))
    return time.monotonic() + want_s


def _await(ctx, read, ready, *, want_s: float, what: str):
    """Read until ``ready(value)``, backing off from 2 s to 30 s; raise with the last value."""
    stop = _deadline(want_s, ctx)
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what}: not reached in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _bounded(undo, gone: tuple, busy: tuple, *, attempts: int = 10):
    """Run ``undo`` until it succeeds or reports ``gone``; retry ``busy`` with backoff, else raise."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _describe(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(ctx, rds, ident):
    """Delete with no final snapshot, then wait until RDS no longer lists the instance."""
    _bounded(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                            DeleteAutomatedBackups=True),
             ("DBInstanceNotFound",), ("InvalidDBInstanceState",))
    _await(ctx, lambda: _describe(rds, ident), lambda d: d is None, want_s=1500,
           what=f"instance {ident} deleted")


def _secret() -> str:
    pool = string.ascii_letters + string.digits
    return "Pw" + "".join(secrets.choice(pool) for _ in range(26))


def _launch(ctx, engine: str, port: int, password: str):
    """A private single-AZ instance of the region's default ``engine`` version reachable only
    from the runner's group; returns its published (host, port) once it is available."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    default = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert default, f"RDS offers no default {engine} version in {ctx.region}"
    version = default[0]["EngineVersion"]
    klass = next((c for c in ("db.t4g.micro", "db.t3.micro") if rds.describe_orderable_db_instance_options(
        Engine=engine, EngineVersion=version, DBInstanceClass=c)["OrderableDBInstanceOptions"]), None)
    assert klass, f"no micro class is orderable for {engine} {version}"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pgtx-sg-"), Description="sim2real database access",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABELS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _bounded(lambda: ec2.delete_security_group(GroupId=sg),
                                    ("InvalidGroup.NotFound",), ("DependencyViolation",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(port)])

    subnets = ctx.unique_name("sim2real-pgtx-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.private_subnet_ids, Tags=_LABELS)
    ctx.on_cleanup(lambda: _bounded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                    ("DBSubnetGroupNotFoundFault",),
                                    ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-pgtx-db-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine=engine, EngineVersion=version, DBInstanceClass=klass,
        AllocatedStorage=20, MasterUsername=_ADMIN, MasterUserPassword=password, DBName=_DB,
        Port=port, DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], PubliclyAccessible=False,
        MultiAZ=False, BackupRetentionPeriod=0, DeletionProtection=False, Tags=_LABELS)
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, ident))
    live = _await(ctx, lambda: _describe(rds, ident),
                  lambda d: d is not None and d["DBInstanceStatus"] == "available",
                  want_s=1500, what=f"instance {ident} available")
    return ctx.endpoint_host(live["Endpoint"]["Address"], int(live["Endpoint"]["Port"]))


def _login(host, port, password, *, autocommit):
    """A TLS session as the admin user; only a first connect that reaches no server (no SQLSTATE)
    is retried, a bounded number of times."""
    import psycopg

    for attempt in range(10):
        try:
            return psycopg.connect(host=host, port=port, user=_ADMIN, password=password,
                                   dbname=_DB, sslmode="require", connect_timeout=15,
                                   autocommit=autocommit)
        except psycopg.OperationalError as exc:
            if exc.sqlstate is not None or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _do(conn, sql) -> list:
    with conn.cursor() as cur:
        cur.execute(sql)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _failure(conn, sql):
    """``(sqlstate, primary message)`` the server refused ``sql`` with; acceptance raises."""
    import psycopg

    try:
        rows = _do(conn, sql)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"the statement was accepted, returning {rows!r}: {sql}")


def _committed(host, port, password) -> list:
    """The keys a separate autocommit session reads."""
    conn = _login(host, port, password, autocommit=True)
    try:
        return [r[0] for r in _do(conn, f"SELECT id FROM {_TABLE} ORDER BY id")]
    finally:
        conn.close()


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A duplicate key (23505) puts the transaction in the aborted state, where every statement is
    refused with 25P02 until ROLLBACK TO SAVEPOINT; work before the savepoint then commits.
    Reference: https://www.postgresql.org/docs/current/sql-savepoint.html
    """
    missing = [m for m in ("psycopg",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    password = _secret()
    host, port = _launch(ctx, "postgres", 5432, password)
    duplicate = ("23505", f'duplicate key value violates unique constraint "{_TABLE}_pkey"')
    aborted = ("25P02", "current transaction is aborted, commands ignored until end of "
                        "transaction block")

    setup = _login(host, port, password, autocommit=True)
    try:
        _do(setup, f"CREATE TABLE {_TABLE} (id integer PRIMARY KEY)")
    finally:
        setup.close()

    tx = _login(host, port, password, autocommit=False)
    try:
        _do(tx, f"INSERT INTO {_TABLE} VALUES (10)")
        _do(tx, "SAVEPOINT before_clash")
        clash = _failure(tx, f"INSERT INTO {_TABLE} VALUES (10)")
        assert clash == duplicate, f"re-inserting key 10 must be refused with {duplicate!r}; got {clash!r}"
        blocked = _failure(tx, f"INSERT INTO {_TABLE} VALUES (20)")
        assert blocked == aborted, (
            f"a valid statement after the failure must be refused with {aborted!r}; got {blocked!r}")
        _do(tx, "ROLLBACK TO SAVEPOINT before_clash")
        _do(tx, f"INSERT INTO {_TABLE} VALUES (20)")
        tx.commit()
    finally:
        tx.close()

    keys = _committed(host, port, password)
    assert keys == [10, 20], (
        f"rolling back to the savepoint must keep key 10 and admit key 20 at commit; read {keys!r}")

    tx = _login(host, port, password, autocommit=False)
    try:
        _do(tx, f"INSERT INTO {_TABLE} VALUES (30)")
        clash = _failure(tx, f"INSERT INTO {_TABLE} VALUES (20)")
        assert clash == duplicate, f"re-inserting key 20 must be refused with {duplicate!r}; got {clash!r}"
        tx.rollback()
    finally:
        tx.close()

    keys = _committed(host, port, password)
    assert keys == [10, 20], (
        f"a transaction aborted without a savepoint must keep none of its work (key 30); read {keys!r}")

    tx = _login(host, port, password, autocommit=False)
    try:
        _do(tx, f"INSERT INTO {_TABLE} VALUES (30)")
        tx.commit()
    finally:
        tx.close()
    keys = _committed(host, port, password)
    assert keys == [10, 20, 30], f"the same insert alone must commit key 30; read {keys!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
