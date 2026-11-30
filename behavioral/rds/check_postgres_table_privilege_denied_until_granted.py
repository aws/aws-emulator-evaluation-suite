"""postgres-table-privilege-denied-until-granted."""

from __future__ import annotations

import importlib.util
import secrets
import string
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "postgres-table-privilege-denied-until-granted"
GROUP = "privileges"
SERVICES = ["rds"]

_ADMIN = "s2radmin"
_APP = "s2r_clerk"
_DB = "s2rledger"
_TABLE = "s2r_ledger"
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
        GroupName=ctx.unique_name("sim2real-pggrant-sg-"), Description="sim2real database access",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABELS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _bounded(lambda: ec2.delete_security_group(GroupId=sg),
                                    ("InvalidGroup.NotFound",), ("DependencyViolation",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(port)])

    subnets = ctx.unique_name("sim2real-pggrant-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.private_subnet_ids, Tags=_LABELS)
    ctx.on_cleanup(lambda: _bounded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                    ("DBSubnetGroupNotFoundFault",),
                                    ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-pggrant-db-")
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


def _login(host, port, user, password):
    """A TLS session in autocommit; only a first connect that reaches no server (no SQLSTATE)
    is retried, a bounded number of times."""
    import psycopg

    for attempt in range(10):
        try:
            return psycopg.connect(host=host, port=port, user=user, password=password,
                                   dbname=_DB, sslmode="require", connect_timeout=15,
                                   autocommit=True)
        except psycopg.OperationalError as exc:
            if exc.sqlstate is not None or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _query(conn, sql) -> list:
    with conn.cursor() as cur:
        cur.execute(sql)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _denied(conn, sql):
    """``(sqlstate, primary message)`` of the refusal; an accepted statement raises."""
    import psycopg

    try:
        rows = _query(conn, sql)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"the statement was admitted, returning {rows!r}: {sql}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A login role with no grant on a table is refused SELECT and INSERT with 42501, a SELECT
    grant opens reads but not writes, and the refused writes leave the table as the owner left it.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.Roles.html
    """
    missing = [m for m in ("psycopg",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    password = _secret()
    app_password = _secret()
    host, port = _launch(ctx, "postgres", 5432, password)
    denial = ("42501", f"permission denied for table {_TABLE}")

    owner = _login(host, port, _ADMIN, password)
    try:
        _query(owner, f"CREATE TABLE {_TABLE} (id integer PRIMARY KEY, memo text NOT NULL)")
        _query(owner, f"INSERT INTO {_TABLE} VALUES (1, 'opening')")
        _query(owner, f"CREATE ROLE {_APP} LOGIN PASSWORD '{app_password}'")
    finally:
        owner.close()

    app = _login(host, port, _APP, app_password)
    try:
        assert _query(app, "SELECT current_user") == [(_APP,)], (
            f"the session must run as {_APP}; got {_query(app, 'SELECT current_user')!r}")
        read = _denied(app, f"SELECT id FROM {_TABLE}")
        assert read == denial, f"an ungranted SELECT must be refused with {denial!r}; got {read!r}"
        write = _denied(app, f"INSERT INTO {_TABLE} VALUES (2, 'intruder')")
        assert write == denial, f"an ungranted INSERT must be refused with {denial!r}; got {write!r}"
    finally:
        app.close()

    owner = _login(host, port, _ADMIN, password)
    try:
        _query(owner, f"GRANT SELECT ON {_TABLE} TO {_APP}")
    finally:
        owner.close()

    app = _login(host, port, _APP, app_password)
    try:
        seen = _query(app, f"SELECT id, memo FROM {_TABLE} ORDER BY id")
        assert seen == [(1, "opening")], f"the SELECT grant must expose the owner's row; got {seen!r}"
        write = _denied(app, f"INSERT INTO {_TABLE} VALUES (3, 'reader')")
        assert write == denial, (
            f"a SELECT grant must not admit an INSERT: expected {denial!r}, got {write!r}")
    finally:
        app.close()

    owner = _login(host, port, _ADMIN, password)
    try:
        rows = _query(owner, f"SELECT id, memo FROM {_TABLE} ORDER BY id")
        assert rows == [(1, "opening")], f"no refused INSERT may leave a row; table holds {rows!r}"
        _query(owner, f"GRANT INSERT ON {_TABLE} TO {_APP}")
    finally:
        owner.close()

    app = _login(host, port, _APP, app_password)
    try:
        _query(app, f"INSERT INTO {_TABLE} VALUES (3, 'reader')")
        rows = _query(app, f"SELECT id, memo FROM {_TABLE} ORDER BY id")
        assert rows == [(1, "opening"), (3, "reader")], (
            f"once INSERT is granted the same write must land; table holds {rows!r}")
    finally:
        app.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
