"""postgres-create-extension-restricted-by-allowed-extensions."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "postgres-create-extension-restricted-by-allowed-extensions"
GROUP = "overly-permissive"
SERVICES = ["rds"]

_USER = "sim2real"
_DB = "simparitydb"
_PASS = "S2r" + secrets.token_urlsafe(18)
_ALLOWED = "pgcrypto,vector"
_BLOCKED = "hstore"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "allowed-extensions"},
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
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _small_class(rds, engine, version):
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _describe_parameter(rds, pg_name, param_name):
    for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=pg_name):
        for p in page["Parameters"]:
            if p["ParameterName"] == param_name:
                return p
    return None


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


def _pg_error(conn, sql):
    """(SQLSTATE, primary message) of the error ``sql`` raises; AssertionError if it succeeds."""
    psycopg = _psycopg()
    try:
        conn.execute(sql)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"expected the engine to refuse {sql!r}, but it succeeded")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """rds.allowed_extensions restricts CREATE EXTENSION to a named list: a listed extension
    installs, and one left off the list is refused with the engine's exact message.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.Extensions.html
    """
    rds = ctx.client("rds")
    engine = "postgres"
    version, family = _default_version(rds, engine)
    klass = _small_class(rds, engine, version)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(DBParameterGroupName=pg_name, DBParameterGroupFamily=family,
                                  Description="sim2real behavioral check", Tags=_TAGS)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",)))
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[{"ParameterName": "rds.allowed_extensions", "ParameterValue": _ALLOWED,
                     "ApplyMethod": "immediate"}])
    param = _describe_parameter(rds, pg_name, "rds.allowed_extensions")
    assert param is not None and param["ParameterValue"] == _ALLOWED, (
        f"modified parameter group does not report rds.allowed_extensions={_ALLOWED!r}: {param!r}")

    sg_id = _open_sg(ctx, 5432)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-ext-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, StorageType="gp3",
        MasterUsername=_USER, MasterUserPassword=_PASS, DBName=_DB,
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        DBParameterGroupName=pg_name, BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_status(rds, inst_id, "available")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    apply_status = _poll(
        lambda: [g.get("ParameterApplyStatus") for g in
                 (_instance(rds, inst_id) or {}).get("DBParameterGroups", [])],
        lambda status: status == ["in-sync"], timeout_s=300)
    assert apply_status == ["in-sync"], (
        f"the parameter group must be in-sync on the instance within 300s; got {apply_status!r}")

    conn = _pg_connect_retry(host, port)
    try:
        shown = _rows(conn, "SHOW rds.allowed_extensions")
        assert shown == [(_ALLOWED,)], f"SHOW rds.allowed_extensions must read back {_ALLOWED!r}: {shown!r}"

        available = _rows(conn, "SELECT name FROM pg_available_extensions WHERE name = %s", (_BLOCKED,))
        assert available == [(_BLOCKED,)], (
            f"{_BLOCKED!r} must be a real extension this engine ships, or the refusal below "
            f"proves nothing about the allow-list: {available!r}")

        for ext in ("pgcrypto", "vector"):
            conn.execute(f'CREATE EXTENSION "{ext}"')
            installed = _rows(conn, "SELECT extname FROM pg_extension WHERE extname = %s", (ext,))
            assert installed == [(ext,)], (
                f"{ext!r} is on rds.allowed_extensions and must install: {installed!r}")

        code, message = _pg_error(conn, f'CREATE EXTENSION "{_BLOCKED}"')
        expected_code = "42501"
        expected_message = f'permission denied to create extension "{_BLOCKED}"'
        assert (code, message) == (expected_code, expected_message), (
            f"an extension left off rds.allowed_extensions must be refused with "
            f"({expected_code!r}, {expected_message!r}), got ({code!r}, {message!r})")

        missing = _rows(conn, "SELECT extname FROM pg_extension WHERE extname = %s", (_BLOCKED,))
        assert missing == [], f"the refused CREATE EXTENSION must not install {_BLOCKED!r}: {missing!r}"

        control = _rows(conn, "SELECT extname FROM pg_extension WHERE extname = 'pgcrypto'")
        assert control == [("pgcrypto",)], (
            f"an allowed extension already installed must remain unaffected: {control!r}")
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
