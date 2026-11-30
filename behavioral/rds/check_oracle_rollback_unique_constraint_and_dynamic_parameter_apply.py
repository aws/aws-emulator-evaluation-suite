"""oracle-rollback-unique-constraint-and-dynamic-parameter-apply."""

from __future__ import annotations

import secrets
import string
import time

import oracledb
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-rollback-unique-constraint-and-dynamic-parameter-apply"
GROUP = "transaction-and-parameter-semantics"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_DBNAME = "ORCL"
_PARAM_NAME = "cursor_sharing"
_PARAM_NEW = "FORCE"
_TAGS = [
    {"Key": "sim2real", "Value": "oracle-rollback-constraint-dynamic-parameter"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(ctx, probe, pred, *, cap_s, interval_s, description):
    """probe() until pred(value) under a deadline capped by the run budget; RAISE at the deadline
    naming the last value seen."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not observed within {timeout_s:.0f}s; last {last!r}")
        time.sleep(interval_s)


def _poll_teardown(probe, pred, *, timeout_s, interval_s, description):
    """A teardown wait: probe() until pred(value); RAISE at the deadline naming the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _retrying_delete(undo, *not_found, timeout_s=900.0):
    """undo() until it succeeds or answers a not-found code; every other error raises."""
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
    """A fresh random admin password per run: letters and digits only."""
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
    _poll_teardown(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
               interval_s=2, description=f"db instance {inst_id} gone")


def _delete_parameter_group(rds, name):
    _retrying_delete(lambda: rds.delete_db_parameter_group(DBParameterGroupName=name),
                     "DBParameterGroupNotFound")


def _default_version(rds, engine):
    """The region's default engine version row for ``engine``."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]


def _small_class(rds, engine, version, license_model):
    """The smallest orderable class for ``engine``/``version`` under ``license_model``."""
    for want in ("db.t3.small", "db.t3.medium", "db.m5.large"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want,
            LicenseModel=license_model, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"no small class is orderable for {engine} {version} {license_model!r}")


def _placement(ctx, port):
    """A security group admitting only the in-VPC runner's group on ``port`` and a DB subnet
    group over the shared network's private subnets; the check never modifies the network."""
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


def _ora_error(fn):
    """``(code, message)`` from the ORA- error ``fn()`` raises; an unexpected success RAISES."""
    try:
        result = fn()
    except oracledb.DatabaseError as exc:
        error, = exc.args
        return error.code, error.message
    raise AssertionError(f"Oracle rejects this call, but it SUCCEEDED and returned {result!r}")


def _connect(host, port, user, password, service_name):
    return oracledb.connect(user=user, password=password, host=host, port=port,
                            service_name=service_name, tcp_connect_timeout=20)


def _connect_first(ctx, host, port, password):
    """The first admin login, retried while the listener lags the instance's available status;
    a server-sent refusal of the credentials (ORA-01017) fails at once."""
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while True:
        try:
            return _connect(host, port, _ADMIN, password, _DBNAME)
        except oracledb.Error as exc:
            if "ORA-01017" in str(exc):
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError("first admin login: the run budget ended first; not graded") from exc
                raise
            time.sleep(10)


def _rows(conn, sql, args=None):
    """Run one native statement and return its rows as tuples."""
    with conn.cursor() as cur:
        cur.execute(sql, args or [])
        return cur.fetchall()


def _execute(conn, sql):
    """Run one native statement on its own cursor."""
    with conn.cursor() as cur:
        cur.execute(sql)


def _system_value(host, port, password, name):
    """V$PARAMETER's value for ``name`` as a new session sees it."""
    conn = _connect(host, port, _ADMIN, password, _DBNAME)
    try:
        return _rows(conn, "SELECT value FROM v$parameter WHERE name = :1", [name])[0][0]
    finally:
        conn.close()


def _db_parameter(rds, group, name):
    """The live ``DescribeDBParameters`` row for ``name`` in ``group``; RAISES if absent."""
    for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=group):
        for p in page["Parameters"]:
            if p["ParameterName"] == name:
                return p
    raise AssertionError(f"parameter {name!r} not found in group {group!r}")


def _apply_status(rds, inst_id, group):
    inst = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    for g in inst["DBParameterGroups"]:
        if g["DBParameterGroupName"] == group:
            return g["ParameterApplyStatus"]
    raise AssertionError(f"parameter group {group!r} not attached to instance {inst_id!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """A rolled-back insert leaves no row; a duplicate primary key is refused ORA-00001 with its
    exact message while the session keeps working; a dynamic parameter-group change reaches
    V$PARAMETER and the group reports in-sync, while the open session survives (no reboot).
    """
    rds = ctx.client("rds")
    engine = "oracle-se2"
    license_model = "license-included"
    version = _default_version(rds, engine)
    engine_version = version["EngineVersion"]
    family = version["DBParameterGroupFamily"]
    db_class = _small_class(rds, engine, engine_version, license_model)
    password = _password()
    subnet_group, sg_id = _placement(ctx, 1521)

    param_group = ctx.unique_name("sim2real-behav-orapg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=param_group, DBParameterGroupFamily=family,
        Description="sim2real oracle dynamic parameter apply", Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_parameter_group(rds, param_group))

    inst_id = ctx.unique_name("sim2real-behav-ora-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=engine_version,
        DBInstanceClass=db_class, AllocatedStorage=20, StorageType="gp3",
        MasterUsername=_ADMIN, MasterUserPassword=password, DBName=_DBNAME,
        LicenseModel=license_model, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], DBParameterGroupName=param_group,
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(
        ctx,
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        cap_s=2400, interval_s=15, description=f"db instance {inst_id} available")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    conn = _connect_first(ctx, host, port, password)
    try:
        _grade_transaction_and_constraint(ctx, conn)
        _grade_dynamic_parameter(ctx, rds, inst_id, param_group, conn, host, port, password)
    finally:
        conn.close()


def _grade_transaction_and_constraint(ctx, conn) -> None:
    table = ctx.unique_name("sim2real_tbl_").replace("-", "_").upper()
    pk = ctx.unique_name("sim2real_pk_").replace("-", "_").upper()
    with conn.cursor() as cur:
        cur.execute(f"CREATE TABLE {table} (id NUMBER CONSTRAINT {pk} PRIMARY KEY, "
                    "label VARCHAR2(40))")
    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, label) VALUES (1, 'alpha')")
    conn.commit()

    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, label) VALUES (2, 'beta')")
    pending = _rows(conn, f"SELECT COUNT(*) FROM {table} WHERE id = 2")[0][0]
    assert pending == 1, (
        f"an uncommitted insert must be visible to its own session before rollback; got {pending!r}")
    conn.rollback()
    remaining = _rows(conn, f"SELECT id, label FROM {table} ORDER BY id")
    assert remaining == [(1, "alpha")], (
        f"a rolled-back insert must leave no trace; expected only the committed row, got {remaining!r}")

    code, message = _ora_error(lambda: _execute(
        conn, f"INSERT INTO {table} (id, label) VALUES (1, 'dup')"))
    # The engine's message is the first line; the client library may append a help line after it.
    expected = f"ORA-00001: unique constraint ({_ADMIN.upper()}.{pk}) violated"
    assert (code, message.split("\n", 1)[0]) == (1, expected), (
        f"a duplicate primary key must be refused as ORA-00001 with its exact message; "
        f"got {(code, message)!r}")

    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, label) VALUES (3, 'gamma')")
    conn.commit()
    survivors = _rows(conn, f"SELECT id, label FROM {table} ORDER BY id")
    assert survivors == [(1, "alpha"), (3, "gamma")], (
        f"the session must still accept statements after a rejected one; got {survivors!r}")


def _grade_dynamic_parameter(ctx, rds, inst_id, param_group, conn, host, port, password) -> None:
    before = _system_value(host, port, password, _PARAM_NAME)
    assert before != _PARAM_NEW, (
        f"{_PARAM_NAME!r} must not already hold the probed value {_PARAM_NEW!r} before the change")

    param = _db_parameter(rds, param_group, _PARAM_NAME)
    assert param["ApplyType"] == "dynamic" and param["IsModifiable"] is True, (
        f"{_PARAM_NAME!r} must be a modifiable dynamic parameter; got {param!r}")

    rds.modify_db_parameter_group(
        DBParameterGroupName=param_group,
        Parameters=[{
            "ParameterName": _PARAM_NAME, "ParameterValue": _PARAM_NEW, "ApplyMethod": "immediate",
        }],
    )
    # The group's status flips to applying asynchronously, so the engine value is the proof:
    # poll V$PARAMETER from a new session until it shows the new value.
    _poll_until(
        ctx, lambda: _system_value(host, port, password, _PARAM_NAME), lambda v: v == _PARAM_NEW,
        cap_s=600, interval_s=5, description=f"V$PARAMETER {_PARAM_NAME!r} = {_PARAM_NEW!r}")
    _poll_until(
        ctx, lambda: _apply_status(rds, inst_id, param_group), lambda s: s == "in-sync",
        cap_s=600, interval_s=2, description=f"parameter group {param_group!r} in-sync")

    declared = _db_parameter(rds, param_group, _PARAM_NAME)["ParameterValue"]
    assert declared == _PARAM_NEW, (
        f"DescribeDBParameters must report the applied value; got {declared!r}")

    # The session opened before the change still answers, so the apply did not reboot.
    alive = _rows(conn, "SELECT 1 FROM dual")
    assert alive == [(1,)], f"the session opened before the change must survive it; got {alive!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
