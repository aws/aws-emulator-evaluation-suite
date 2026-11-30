"""mysql-duplicate-primary-key-rejects-the-whole-multi-row-insert."""

from __future__ import annotations

import importlib.util
import secrets
import string
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "mysql-duplicate-primary-key-rejects-the-whole-multi-row-insert"
GROUP = "constraints"
SERVICES = ["rds"]

_ADMIN = "s2radmin"
_SCHEMA = "s2rkeys"
_TABLE = "s2r_parts"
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
        GroupName=ctx.unique_name("sim2real-dupkey-sg-"), Description="sim2real database access",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABELS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _bounded(lambda: ec2.delete_security_group(GroupId=sg),
                                    ("InvalidGroup.NotFound",), ("DependencyViolation",)))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(port)])

    subnets = ctx.unique_name("sim2real-dupkey-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.private_subnet_ids, Tags=_LABELS)
    ctx.on_cleanup(lambda: _bounded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                    ("DBSubnetGroupNotFoundFault",),
                                    ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-dupkey-db-")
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


def _session(host, port, password):
    """An autocommit TLS session as the admin user; the first one waits out a listener that is
    not answering yet (client error 2003), and any error the server sent raises at once."""
    import pymysql

    for attempt in range(10):
        try:
            return pymysql.connect(host=host, port=port, user=_ADMIN, password=password,
                                   database=_SCHEMA, autocommit=True, connect_timeout=15,
                                   ssl={"check_hostname": False, "verify_mode": "none"})
        except pymysql.err.OperationalError as exc:
            if exc.args[0] != 2003 or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _run(conn, sql, args=None) -> int:
    with conn.cursor() as cur:
        return cur.execute(sql, args)


def _contents(conn) -> list:
    with conn.cursor() as cur:
        cur.execute(f"SELECT id, label FROM {_TABLE} ORDER BY id")
        return [tuple(r) for r in cur.fetchall()]


def _refused(conn, sql, args=None):
    """``(errno, message)`` the server answered; a statement it accepted raises instead."""
    import pymysql

    try:
        count = _run(conn, sql, args)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1]
    raise AssertionError(f"the statement was accepted, affecting {count!r} row(s): {sql}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A multi-row INSERT carrying one existing primary key is refused with 1062 and lands none of
    its rows, an UPDATE onto a taken key is refused alike, and the same rows without the clash land.
    Reference: https://dev.mysql.com/doc/refman/8.0/en/innodb-error-handling.html
    """
    missing = [m for m in ("pymysql",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    password = _secret()
    host, port = _launch(ctx, "mysql", 3306, password)

    writer = _session(host, port, password)
    try:
        _run(writer, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, label VARCHAR(16) NOT NULL) "
                     "ENGINE=InnoDB")
        seeded = _run(writer, f"INSERT INTO {_TABLE} VALUES (1, 'north'), (2, 'south')")
        assert seeded == 2, f"seeding two distinct keys must land both rows; affected {seeded!r}"

        clash = _refused(writer, f"INSERT INTO {_TABLE} VALUES (3, 'east'), (2, 'again'), "
                                 "(4, 'west')")
        assert clash == (1062, f"Duplicate entry '2' for key '{_TABLE}.PRIMARY'"), (
            f"a multi-row INSERT repeating key 2 must be refused with 1062 naming the key; "
            f"got {clash!r}")

        moved = _refused(writer, f"UPDATE {_TABLE} SET id = 1 WHERE id = 2")
        assert moved == (1062, f"Duplicate entry '1' for key '{_TABLE}.PRIMARY'"), (
            f"an UPDATE moving row 2 onto key 1 must be refused with 1062; got {moved!r}")
    finally:
        writer.close()

    reader = _session(host, port, password)
    try:
        after = _contents(reader)
        assert after == [(1, "north"), (2, "south")], (
            f"neither refused statement may leave a row behind (not even 3 or 4, which preceded "
            f"and followed the clash); table holds {after!r}")
        landed = _run(reader, f"INSERT INTO {_TABLE} VALUES (3, 'east'), (4, 'west')")
        assert landed == 2, f"the same INSERT without key 2 must land both rows; affected {landed!r}"
    finally:
        reader.close()

    check = _session(host, port, password)
    try:
        final = _contents(check)
        assert final == [(1, "north"), (2, "south"), (3, "east"), (4, "west")], (
            f"a fresh session must read the two seeded rows and the two admitted ones; got {final!r}")
    finally:
        check.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
