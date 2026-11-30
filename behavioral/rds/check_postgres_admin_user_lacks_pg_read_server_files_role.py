"""postgres-admin-user-lacks-pg-read-server-files-role."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "postgres-admin-user-lacks-pg-read-server-files-role"
GROUP = "overly-permissive"
SERVICES = ["rds"]

_USER = "sim2real"
_DB = "simparitydb"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "pg-read-server-files"},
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
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_status(rds, inst_id, status, *, timeout_s=2100):
    inst = _poll(lambda: _instance(rds, inst_id),
                lambda i: i is not None and i.get("DBInstanceStatus") == status,
                timeout_s=timeout_s)
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for {status!r}"
    assert inst["DBInstanceStatus"] == status, (
        f"DB instance {inst_id} did not reach {status!r} within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}")
    return inst


def _delete_instance(rds, inst_id, *, timeout_s=1500):
    deadline = time.monotonic() + timeout_s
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
            inst = _instance(rds, inst_id)
            if inst is not None and inst.get("DBInstanceStatus") == "deleting":
                break
        time.sleep(2)
    gone = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                timeout_s=max(60.0, deadline - time.monotonic()), interval_s=2)
    if gone is not None:
        raise RuntimeError(f"DB instance {inst_id} still present {timeout_s}s after delete")


def _retry_delete(delete, busy_codes, gone_codes, *, timeout_s=1500.0, interval_s=2):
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
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",)))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _subnet_group(ctx, rds):
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
        ("DBSubnetGroupNotFoundFault",)))
    return name


def _default_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _small_class(rds, engine, version):
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _psycopg():
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
    return psycopg


def _pg_connect_retry(host, port, *, budget_s=420):
    psycopg = _psycopg()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            conn = psycopg.connect(host=host, port=int(port), user=_USER, password=_PASS,
                                   dbname=_DB, connect_timeout=15)
            conn.autocommit = True
            return conn
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a postgres connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}") from exc
            time.sleep(2)


def _rows(conn, sql, params=None):
    cur = conn.execute(sql, params)
    return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _pg_error(conn, sql, params=None):
    """(SQLSTATE, primary message) of the error ``sql`` raises; AssertionError if it succeeds."""
    psycopg = _psycopg()
    try:
        conn.execute(sql, params)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"expected the engine to refuse {sql!r}, but it succeeded")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """The admin user is not a member of the pg_read_server_files default role: reading a
    server-side file through pg_read_file is refused, while rds_superuser membership stands.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.Roles.html
    """
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_version(rds, engine)
    klass = _small_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-filerole-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, StorageType="gp3",
        MasterUsername=_USER, MasterUserPassword=_PASS, DBName=_DB,
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_status(rds, inst_id, "available")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    conn = _pg_connect_retry(host, port)
    try:
        denied_roles = ["pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"]
        for role in denied_roles:
            got = _rows(conn, "SELECT pg_has_role(current_user, %s, 'MEMBER')", (role,))
            assert got == [(False,)], f"the admin user must NOT be a member of {role!r}: {got!r}"
        got = _rows(conn, "SELECT pg_has_role(current_user, 'rds_superuser', 'MEMBER')")
        assert got == [(True,)], f"the admin user must remain a member of rds_superuser: {got!r}"

        probe_path = "/etc/hostname"
        code, message = _pg_error(conn, "SELECT pg_read_file(%s)", (probe_path,))
        assert (code, message) == (
            "42501", "permission denied for function pg_read_file",
        ), (
            f"reading a server-side file without pg_read_server_files must be refused with "
            f"('42501', 'permission denied for function pg_read_file'), got ({code!r}, {message!r})")

        code, message = _pg_error(conn, "SELECT pg_ls_dir(%s)", ("/tmp",))
        assert (code, message) == (
            "42501", "permission denied for function pg_ls_dir",
        ), (
            f"listing a server-side directory without pg_read_server_files must be refused with "
            f"('42501', 'permission denied for function pg_ls_dir'), got ({code!r}, {message!r})")

        # positive control: the instance and session remain fully usable after both refusals.
        control = _rows(conn, "SELECT current_user, current_database()")
        assert control == [(_USER, _DB)], f"the session must still be live and correct: {control!r}"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
