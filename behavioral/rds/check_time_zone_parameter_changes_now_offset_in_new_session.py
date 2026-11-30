"""time-zone-parameter-changes-now-offset-in-new-session."""

from __future__ import annotations

import datetime
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "time-zone-parameter-changes-now-offset-in-new-session"
GROUP = "parameter_groups"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_NEW_TZ = "Asia/Karachi"
_NEW_OFFSET = datetime.timedelta(hours=5)
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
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
    """DescribeDBInstances for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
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
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            inst = _instance(rds, inst_id)
            if inst is not None and inst.get("DBInstanceStatus") == "deleting":
                break
        time.sleep(2)
    gone = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=max(60.0, deadline - time.monotonic()),
        interval_s=2,
    )
    if gone is not None:
        raise RuntimeError(f"DB instance {inst_id} still present {timeout_s}s after delete")


def _retry_delete(delete, busy_codes, gone_codes, *, timeout_s=1500.0, interval_s=2):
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


def _drop_parameter_group(rds, pg_name, *, timeout_s=300):
    """Delete a DB parameter group, retrying while a deleting instance still references it."""
    _retry_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",), timeout_s=timeout_s,
    )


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


def _small_class(rds, engine, version):
    """The smallest burstable class orderable for this engine version."""
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _dial(ctx, inst):
    """The (host, port) the check's driver connects to for an instance's published endpoint."""
    port = inst["Endpoint"]["Port"]
    assert isinstance(port, int) and 0 < port < 65536, f"endpoint port {port!r} is not a port"
    return ctx.endpoint_host(inst["Endpoint"]["Address"], port)


def _pymysql():
    try:
        import pymysql
    except ImportError as exc:
        raise RequiredToolMissing(["pymysql"]) from exc
    return pymysql


def _my_connect(host, port, *, connect_timeout=15):
    """One autocommit pymysql connection to the instance's database."""
    pymysql = _pymysql()
    return pymysql.connect(
        host=host, port=int(port), user=_USER, password=_PASS, database=_DB,
        connect_timeout=connect_timeout, autocommit=True, charset="utf8mb4",
    )


def _my_connect_retry(host, port, *, budget_s=420):
    """_my_connect, retried while a just-available endpoint still refuses connections."""
    pymysql = _pymysql()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _my_connect(host, port)
        except pymysql.err.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a mysql connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}"
                ) from exc
            time.sleep(2)


def _rows(conn, sql, params=None):
    """Execute one statement; its rows as tuples ([] when it returns no result set)."""
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _assert_unchanged(observe, expected, *, window_s=10.0, interval_s=2.0, what=""):
    """Assert observe() keeps returning ``expected`` for ``window_s``; never a disguised sleep."""
    deadline = time.monotonic() + window_s
    while True:
        got = observe()
        assert got == expected, f"{what} must keep reading {expected!r}; got {got!r}"
        if time.monotonic() >= deadline:
            return
        time.sleep(interval_s)


def _now_offset(host, port):
    """A fresh session's TIMEDIFF(NOW(), UTC_TIMESTAMP()), its time_zone's UTC offset."""
    conn = _my_connect_retry(host, port)
    try:
        return _rows(conn, "SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())")[0][0]
    finally:
        conn.close()


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A parameter group's dynamic time_zone value changes NOW()'s UTC offset in a brand-new
    session while a session already open when the change was made keeps its original offset.
    Reference: https://dev.mysql.com/doc/refman/8.4/en/time-zone-support.html
    """
    rds = ctx.client("rds")
    version, family = _default_version(rds, "mysql")

    params = {
        p["ParameterName"]: p
        for page in rds.get_paginator("describe_engine_default_parameters").paginate(
            DBParameterGroupFamily=family
        )
        for p in page["EngineDefaults"]["Parameters"]
    }
    assert params.get("time_zone", {}).get("ApplyType") == "dynamic", (
        f"time_zone must be ApplyType 'dynamic' in family {family}; got "
        f"{params.get('time_zone', {}).get('ApplyType')!r}"
    )

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real time_zone data-plane effect",
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_parameter_group(rds, pg_name))

    sg_id = _open_sg(ctx, 3306)
    subnet_group = _subnet_group(ctx, rds)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine="mysql",
        EngineVersion=version,
        DBInstanceClass=_small_class(rds, "mysql", version),
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_status(rds, inst_id, "available")
    host, port = _dial(ctx, inst)

    conn_old = _my_connect_retry(host, port)
    try:
        before = _rows(conn_old, "SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())")[0][0]
        assert before != _NEW_OFFSET, (
            f"test precondition: the instance's starting UTC offset must differ from the "
            f"{_NEW_OFFSET} we are about to set, or the check proves nothing; got {before!r}"
        )

        rds.modify_db_parameter_group(
            DBParameterGroupName=pg_name,
            Parameters=[
                {"ParameterName": "time_zone", "ParameterValue": _NEW_TZ, "ApplyMethod": "immediate"}
            ],
        )
        stored = _poll(
            lambda: {
                p["ParameterName"]: p["ParameterValue"]
                for page in rds.get_paginator("describe_db_parameters").paginate(
                    DBParameterGroupName=pg_name, Source="user"
                )
                for p in page["Parameters"]
            }.get("time_zone"),
            lambda v: v == _NEW_TZ,
            timeout_s=120,
            interval_s=2,
        )
        assert stored == _NEW_TZ, (
            f"the control plane must record time_zone={_NEW_TZ!r} as a user override; got "
            f"{stored!r}"
        )

        # --- the already-open session keeps the offset it connected with.
        _assert_unchanged(
            lambda: _rows(conn_old, "SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())")[0][0],
            before,
            what="a session open before the parameter change",
        )

        # --- a brand-new session picks up the new value.
        new_offset = _poll(
            lambda: _now_offset(host, port),
            lambda v: v == _NEW_OFFSET,
            timeout_s=180,
            interval_s=2,
        )
        assert new_offset == _NEW_OFFSET, (
            f"a new session must read NOW()'s UTC offset as {_NEW_OFFSET}; got {new_offset!r}"
        )

        # --- the original session is still unaffected by the now-propagated change.
        final_old = _rows(conn_old, "SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())")[0][0]
        assert final_old == before, (
            f"the original session's offset must never change mid-session: {final_old!r}"
        )
    finally:
        conn_old.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
