"""mysql-table-privilege-denied-until-granted."""

from __future__ import annotations

import importlib.util
import secrets
import string
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "mysql-table-privilege-denied-until-granted"
GROUP = "privileges"
SERVICES = ["rds"]

_ADMIN = "s2radmin"
_APP = "s2r_app"
_SCHEMA = "s2rgrants"
_OPEN = "s2r_catalog"
_SHUT = "s2r_payroll"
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
        GroupName=ctx.unique_name("sim2real-grant-sg-"), Description="sim2real database access",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABELS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _bounded(lambda: ec2.delete_security_group(GroupId=sg),
                                    ("InvalidGroup.NotFound",), ("DependencyViolation",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(port)])

    subnets = ctx.unique_name("sim2real-grant-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.private_subnet_ids, Tags=_LABELS)
    ctx.on_cleanup(lambda: _bounded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                    ("DBSubnetGroupNotFoundFault",),
                                    ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-grant-db-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine=engine, EngineVersion=version, DBInstanceClass=klass,
        AllocatedStorage=20, MasterUsername=_ADMIN, MasterUserPassword=password, DBName=_SCHEMA,
        Port=port, DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], PubliclyAccessible=False,
        MultiAZ=False, BackupRetentionPeriod=0, DeletionProtection=False, Tags=_LABELS)
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, ident))
    live = _await(ctx, lambda: _describe(rds, ident),
                  lambda d: d is not None and d["DBInstanceStatus"] == "available",
                  want_s=1500, what=f"instance {ident} available")
    return ctx.endpoint_host(live["Endpoint"]["Address"], int(live["Endpoint"]["Port"]))


def _login(host, port, user, password):
    """An autocommit TLS session; waits out a listener that is not answering yet (client error
    2003), and any error the server sent raises at once."""
    import pymysql

    for attempt in range(10):
        try:
            return pymysql.connect(host=host, port=port, user=user, password=password,
                                   database=_SCHEMA, autocommit=True, connect_timeout=15,
                                   ssl={"check_hostname": False, "verify_mode": "none"})
        except pymysql.err.OperationalError as exc:
            if exc.args[0] != 2003 or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _query(conn, sql, args=None) -> list:
    with conn.cursor() as cur:
        cur.execute(sql, args)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _denied(conn, sql):
    """``(errno, message)`` the server refused ``sql`` with; an accepted statement raises."""
    import pymysql

    try:
        rows = _query(conn, sql)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1]
    raise AssertionError(f"the statement was admitted, returning {rows!r}: {sql}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A user granted only SELECT on one table is refused with 1142 reading another table or
    writing its own, the refused INSERT leaves no row, and once INSERT is granted it lands.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.MasterAccounts.html
    """
    missing = [m for m in ("pymysql",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    password = _secret()
    app_password = _secret()
    host, port = _launch(ctx, "mysql", 3306, password)

    admin = _login(host, port, _ADMIN, password)
    try:
        for table in (_OPEN, _SHUT):
            _query(admin, f"CREATE TABLE {table} (id INT PRIMARY KEY, note VARCHAR(16))")
            _query(admin, f"INSERT INTO {table} VALUES (1, 'seed')")
        _query(admin, f"CREATE USER '{_APP}'@'%' IDENTIFIED BY '{app_password}'")
        _query(admin, f"GRANT SELECT ON {_SCHEMA}.{_OPEN} TO '{_APP}'@'%'")
    finally:
        admin.close()

    app = _login(host, port, _APP, app_password)
    try:
        assert _query(app, f"SELECT id, note FROM {_OPEN}") == [(1, "seed")], (
            f"the granted SELECT must read the seeded row of {_OPEN}")
        who = _query(app, "SELECT USER()")[0][0]
        assert who.startswith(f"{_APP}@"), f"USER() must name the application user; got {who!r}"
        source = who.split("@", 1)[1]

        read = _denied(app, f"SELECT id FROM {_SHUT}")
        assert read == (1142, f"SELECT command denied to user '{_APP}'@'{source}' for table "
                              f"'{_SHUT}'"), (
            f"reading an ungranted table must be refused with 1142 naming it; got {read!r}")
        write = _denied(app, f"INSERT INTO {_OPEN} VALUES (2, 'intruder')")
        assert write == (1142, f"INSERT command denied to user '{_APP}'@'{source}' for table "
                               f"'{_OPEN}'"), (
            f"writing a table granted only SELECT must be refused with 1142; got {write!r}")
    finally:
        app.close()

    admin = _login(host, port, _ADMIN, password)
    try:
        held = _query(admin, f"SELECT id FROM {_OPEN} ORDER BY id")
        assert held == [(1,)], f"the refused INSERT must leave no row; {_OPEN} holds {held!r}"
        _query(admin, f"GRANT INSERT ON {_SCHEMA}.{_OPEN} TO '{_APP}'@'%'")
    finally:
        admin.close()

    app = _login(host, port, _APP, app_password)
    try:
        _query(app, f"INSERT INTO {_OPEN} VALUES (2, 'granted')")
        still = _denied(app, f"SELECT id FROM {_SHUT}")
        assert still == read, (
            f"granting INSERT on one table must not open another: expected {read!r}, got {still!r}")
    finally:
        app.close()

    admin = _login(host, port, _ADMIN, password)
    try:
        rows = _query(admin, f"SELECT id, note FROM {_OPEN} ORDER BY id")
        assert rows == [(1, "seed"), (2, "granted")], (
            f"after the INSERT grant the same write must land; {_OPEN} holds {rows!r}")
    finally:
        admin.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
