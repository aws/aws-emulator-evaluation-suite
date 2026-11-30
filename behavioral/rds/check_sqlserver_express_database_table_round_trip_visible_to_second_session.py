"""sqlserver-express-database-table-round-trip-visible-to-second-session."""

from __future__ import annotations

import string
import time

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqlserver-express-database-table-round-trip-visible-to-second-session"
GROUP = "data-plane-round-trip"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_TAGS = [
    {"Key": "sim2real", "Value": "sqlserver-express-database-table-round-trip-visible-to-second-session"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """probe() until pred(value); RAISE at the deadline naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


def _retrying_delete(undo, *not_found, timeout_s=900.0):
    """undo() until it succeeds or answers a not-found code; a dependency still held is retried
    to the deadline and then RAISED, every other error raises at once (a failed delete raises)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code not in _RETRYABLE or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _password():
    """A fresh random admin password per run: letters and digits only (engines refuse / @ \" ')."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(25))


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retrying_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                       DeleteAutomatedBackups=True),
        "DBInstanceNotFound", timeout_s=1800.0)
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} gone")


def _default_version(rds, engine):
    """The region's default engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _small_class(rds, engine, version):
    """The smallest license-included class orderable for this engine version."""
    for want in ("db.t3.micro", "db.t3.small"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want,
            LicenseModel="license-included", MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"no small license-included class is orderable for {engine} {version}")


def _placement(ctx, port):
    """A security group admitting only the in-VPC runner to ``port`` and a DB subnet group over
    the shared network's private subnets; the check never modifies the shared network itself."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds connection",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"))
    return group, sg_id


def _create_instance(ctx, rds, *, engine, version, password, subnet_group, sg_id):
    """A single-AZ, no-backup, gp3 instance with no public address; teardown registered before
    any assertion; returns the described instance once it reports ``available``."""
    inst_id = ctx.unique_name("sim2real-behav-mssql-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20,
        StorageType="gp3", LicenseModel="license-included",
        MasterUsername=_ADMIN, MasterUserPassword=password,
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(lambda: _instance(rds, inst_id),
                       lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                       timeout_s=2100, interval_s=2, description=f"db instance {inst_id} available")
    return inst


def _server_error(exc):
    """``(server error number, message)`` of a pymssql error: the driver appends its own DB-Lib
    lines after the server's message, so the message is the text before the first of them."""
    # A login failure carries ((number, message),); a statement error carries (number, message).
    number, raw = exc.args[0] if isinstance(exc.args[0], tuple) else exc.args[:2]
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    return number, text.split("DB-Lib error message", 1)[0].rstrip()


def _connect(host, port, user, password, database, *, timeout=30):
    import pymssql

    return pymssql.connect(
        server=host, port=port, user=user, password=password, database=database,
        encryption="require", login_timeout=timeout, timeout=timeout, autocommit=True,
    )


def _connect_first(host, port, user, password, database, *, budget_s=300):
    """The first login after 'available', retried only while the listener is not yet answering;
    a refusal the server itself sent (a login failure) fails at once."""
    import pymssql

    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _connect(host, port, user, password, database)
        except pymssql.Error as exc:
            if _server_error(exc)[0] == 18456 or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A database, table and row created over the native SQL Server protocol are visible to a
    second, independent session once the insert commits.
    """
    rds = ctx.client("rds")
    version, _family = _default_version(rds, "sqlserver-ex")
    password = _password()
    subnet_group, sg_id = _placement(ctx, 1433)
    inst = _create_instance(ctx, rds, engine="sqlserver-ex", version=version, password=password,
                            subnet_group=subnet_group, sg_id=sg_id)
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    db_name = ctx.unique_name("sim2real_db_").replace("-", "_")[:60]
    table_name = "sim2real_t"

    admin = _connect_first(host, port, _ADMIN, password, "master")
    try:
        _rows(admin, f"CREATE DATABASE [{db_name}]")
        _poll_until(
            lambda: _rows(admin, "SELECT state_desc FROM sys.databases WHERE name = %s",
                         (db_name,)),
            lambda rows: rows == [("ONLINE",)],
            timeout_s=120, interval_s=2, description=f"database {db_name!r} ONLINE",
        )
    finally:
        admin.close()

    writer = _connect(host, port, _ADMIN, password, db_name)
    try:
        _rows(writer, f"CREATE TABLE {table_name} (id INT PRIMARY KEY, value NVARCHAR(100) NOT NULL)")
        _rows(writer, f"INSERT INTO {table_name} (id, value) VALUES (1, %s)", ("hello-sim2real",))
        own = _rows(writer, f"SELECT id, value FROM {table_name} WHERE id = 1")
        assert own == [(1, "hello-sim2real")], f"the writer's own session must see its insert: {own!r}"
    finally:
        writer.close()

    reader = _connect(host, port, _ADMIN, password, db_name)
    try:
        seen = _rows(reader, f"SELECT id, value FROM {table_name} WHERE id = 1")
        assert seen == [(1, "hello-sim2real")], (
            f"a second, independent session must read the committed row: {seen!r}")
        count = _rows(reader, f"SELECT COUNT(*) FROM {table_name}")
        assert count == [(1,)], f"the table must hold exactly the one inserted row: {count!r}"
    finally:
        reader.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
