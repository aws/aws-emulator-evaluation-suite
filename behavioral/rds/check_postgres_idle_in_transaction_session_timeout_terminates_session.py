"""postgres-idle-in-transaction-session-timeout-terminates-session."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "postgres-idle-in-transaction-session-timeout-terminates-session"
GROUP = "connection-semantics"
SERVICES = ["rds"]

_USER = "sim2real"
_DB = "simparitydb"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TIMEOUT_MS = 2000
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "idle-in-transaction-session-timeout"},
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


def _pg_connect(host, port, *, autocommit, connect_timeout=15):
    psycopg = _psycopg()
    conn = psycopg.connect(host=host, port=int(port), user=_USER, password=_PASS, dbname=_DB,
                           connect_timeout=connect_timeout)
    conn.autocommit = autocommit
    return conn


def _pg_connect_retry(host, port, *, autocommit, budget_s=420):
    psycopg = _psycopg()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _pg_connect(host, port, autocommit=autocommit)
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a postgres connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}") from exc
            time.sleep(2)


def _rows(conn, sql, params=None):
    cur = conn.execute(sql, params)
    return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


# timing:real-time — ttl: 2 s
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """idle_in_transaction_session_timeout terminates a session idle inside an open transaction
    with 25P03, while a fresh session on the same instance still logs in and runs queries.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkWithParamGroups.html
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
        Parameters=[{"ParameterName": "idle_in_transaction_session_timeout",
                     "ParameterValue": str(_TIMEOUT_MS), "ApplyMethod": "immediate"}])
    param = _describe_parameter(rds, pg_name, "idle_in_transaction_session_timeout")
    assert param is not None and param["ParameterValue"] == str(_TIMEOUT_MS), (
        f"modified parameter group does not report idle_in_transaction_session_timeout="
        f"{_TIMEOUT_MS}: {param!r}")

    sg_id = _open_sg(ctx, 5432)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-idletx-")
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

    idle_conn = _pg_connect_retry(host, port, autocommit=False)
    try:
        pid = idle_conn.info.backend_pid
        assert _rows(idle_conn, "SELECT 1") == [(1,)], "opening the transaction must succeed"

        monitor = _pg_connect_retry(host, port, autocommit=True)
        try:
            def _idle_seconds():
                got = _rows(monitor,
                           "SELECT state, EXTRACT(EPOCH FROM (now() - state_change)) "
                           "FROM pg_stat_activity WHERE pid = %s", (pid,))
                return got[0] if got else None

            overdue = _TIMEOUT_MS / 1000.0 + 5.0
            deadline = time.monotonic() + max(60.0, overdue * 3)
            last = _idle_seconds()
            while last is not None and not (
                last[0] == "idle in transaction" and last[1] is not None and last[1] >= overdue
            ):
                assert time.monotonic() < deadline, (
                    f"session {pid} never reached {overdue}s idle-in-transaction; last {last!r}")
                time.sleep(1.0)
                last = _idle_seconds()

            try:
                idle_conn.execute("SELECT 1")
            except Exception as exc:  # noqa: BLE001 - the server's own FATAL is the artifact
                psycopg = _psycopg()
                assert isinstance(exc, psycopg.Error), f"unexpected exception type: {exc!r}"
                code, message = exc.sqlstate, exc.diag.message_primary
            else:
                raise AssertionError(
                    f"session {pid} was expected to be TERMINATED by the idle-in-transaction "
                    f"timeout but a query on it still succeeded")
            assert code == "25P03", f"expected SQLSTATE 25P03, got {code!r} ({message!r})"
            assert message == "terminating connection due to idle-in-transaction timeout", (
                f"unexpected message for the idle-in-transaction termination: {message!r}")

            control = _rows(monitor, "SELECT 1")
            assert control == [(1,)], (
                f"a fresh session on the same instance must still work after the timeout "
                f"terminated the idle one: {control!r}")
        finally:
            monitor.close()
    finally:
        idle_conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
