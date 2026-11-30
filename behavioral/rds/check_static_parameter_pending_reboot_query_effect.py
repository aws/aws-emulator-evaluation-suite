"""static-parameter-pending-reboot-query-effect."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "static-parameter-pending-reboot-query-effect"
GROUP = 'parameter_groups'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_STATIC_PARAM = "max_connections"
_STATIC_VALUE = "123"
_DYNAMIC_PARAM = "log_min_duration_statement"
_DYNAMIC_VALUE = "2500"
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


# ===== helpers =====


def _poll(fn, pred, *, timeout_s, interval_s=15):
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
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=2100):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _delete_instance(rds, inst_id):
    """Issue the delete with no final snapshot and return without waiting; the subnet group and
    security group teardowns wait for the instance to release them."""
    _delete_until_accepted(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )


def _delete_until_accepted(delete, busy_codes, gone_codes, *, timeout_s, settled=None):
    """Issue a teardown delete: done on a gone code, or on a busy code once settled() holds; busy
    codes are retried every 2 s to the deadline and every other error raised."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return
            if code not in busy_codes:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _drop_parameter_group(rds, pg_name, *, timeout_s=300):
    """Delete a DB parameter group, retrying while a deleting instance still references it."""
    _delete_until_accepted(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",), timeout_s=timeout_s,
    )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_until_accepted(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _postgres_family(rds):
    """The default postgres engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    if not versions:
        raise AssertionError("no postgres engine version is orderable in this region")
    v = versions[0]
    return v["EngineVersion"], v["DBParameterGroupFamily"]


def _sql_connect(host, port, dbname):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_connect_with_retry(host, port, dbname, *, budget_s=420):
    """_sql_connect with retry: a just-available/just-rebooted endpoint refuses briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, dbname)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return list(cur.fetchall())
    finally:
        cur.close()


def _setting(host, port, name):
    """The engine's live value for a GUC, read over SQL."""
    conn = _sql_connect_with_retry(host, port, _DB)
    try:
        rows = _sql_rows(conn, f"SELECT current_setting('{name}')")
        return str(rows[0][0])
    finally:
        conn.close()


def _apply_status(rds, inst_id, pg_name):
    """ParameterApplyStatus for pg_name as reported on the instance."""
    inst = _instance(rds, inst_id)
    if inst is None:
        return None
    for pg in inst.get("DBParameterGroups", []):
        if pg.get("DBParameterGroupName") == pg_name:
            return pg.get("ParameterApplyStatus")
    return None
# ===== end helpers =====


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A static parameter change is pending-reboot on the control plane and inert in the engine until
    RebootDBInstance, then in-sync and live; a dynamic parameter set in the same call takes effect
    in the engine without a reboot."""
    rds = ctx.client("rds")
    version, family = _postgres_family(rds)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real static-vs-dynamic parameter apply semantics",
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_parameter_group(rds, pg_name))

    # The engine model itself must classify these two parameters differently.
    params = {
        p["ParameterName"]: p
        for page in rds.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=pg_name
        )
        for p in page.get("Parameters", [])
    }
    assert params.get(_STATIC_PARAM, {}).get("ApplyType") == "static", (
        f"{_STATIC_PARAM} must be ApplyType 'static' in family {family}; got "
        f"{params.get(_STATIC_PARAM, {}).get('ApplyType')!r}"
    )
    assert params.get(_DYNAMIC_PARAM, {}).get("ApplyType") == "dynamic", (
        f"{_DYNAMIC_PARAM} must be ApplyType 'dynamic' in family {family}; got "
        f"{params.get(_DYNAMIC_PARAM, {}).get('ApplyType')!r}"
    )

    sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _wait_instance_available(rds, inst_id)
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))
    assert _apply_status(rds, inst_id, pg_name) == "in-sync", (
        "a freshly-created instance with an unmodified parameter group must report "
        f"ParameterApplyStatus 'in-sync'; got {_apply_status(rds, inst_id, pg_name)!r}"
    )

    baseline_static = _setting(host_dial, port_dial, _STATIC_PARAM)
    assert baseline_static != _STATIC_VALUE, (
        f"test precondition: the default {_STATIC_PARAM} ({baseline_static}) must differ from "
        f"the value we set ({_STATIC_VALUE}) or the check proves nothing"
    )

    # --- Change one static and one dynamic parameter in a single call.
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {
                "ParameterName": _STATIC_PARAM,
                "ParameterValue": _STATIC_VALUE,
                "ApplyMethod": "pending-reboot",
            },
            {
                "ParameterName": _DYNAMIC_PARAM,
                "ParameterValue": _DYNAMIC_VALUE,
                "ApplyMethod": "immediate",
            },
        ],
    )
    stored = {
        p["ParameterName"]: p
        for page in rds.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=pg_name, Source="user"
        )
        for p in page.get("Parameters", [])
    }
    assert stored.get(_STATIC_PARAM, {}).get("ParameterValue") == _STATIC_VALUE, (
        f"Source='user' must list the modified static parameter; got {stored.get(_STATIC_PARAM)!r}"
    )
    assert stored[_STATIC_PARAM].get("ApplyMethod") == "pending-reboot", (
        f"ApplyMethod must round-trip as 'pending-reboot'; got "
        f"{stored[_STATIC_PARAM].get('ApplyMethod')!r}"
    )
    assert stored.get(_DYNAMIC_PARAM, {}).get("ApplyMethod") == "immediate", (
        f"ApplyMethod must round-trip as 'immediate'; got {stored.get(_DYNAMIC_PARAM)!r}"
    )

    # --- (1) The instance advertises the pending reboot.
    status = _poll(
        lambda: _apply_status(rds, inst_id, pg_name),
        lambda s: s == "pending-reboot",
        timeout_s=600,
        interval_s=10,
    )
    assert status == "pending-reboot", (
        "changing a static parameter must move DBParameterGroups[].ParameterApplyStatus to "
        f"'pending-reboot' on the attached instance; got {status!r}"
    )

    # --- (2) The engine must NOT have picked it up yet, and (4) the dynamic one must have.
    assert _setting(host_dial, port_dial, _STATIC_PARAM) == baseline_static, (
        f"a static parameter must stay inert until reboot: the engine already reports "
        f"{_STATIC_PARAM}={_setting(host_dial, port_dial, _STATIC_PARAM)} instead of {baseline_static}"
    )
    live_dynamic = _poll(
        lambda: _setting(host_dial, port_dial, _DYNAMIC_PARAM),
        lambda v: v in (_DYNAMIC_VALUE, f"{_DYNAMIC_VALUE}ms", "2500ms", "2s500ms"),
        timeout_s=300,
        interval_s=15,
    )
    assert live_dynamic in (_DYNAMIC_VALUE, f"{_DYNAMIC_VALUE}ms", "2500ms", "2s500ms"), (
        f"a dynamic parameter with ApplyMethod='immediate' must reach the engine without a "
        f"reboot; {_DYNAMIC_PARAM} reads {live_dynamic!r}"
    )

    # --- (3) Reboot applies it and clears the pending state.
    rds.reboot_db_instance(DBInstanceIdentifier=inst_id)
    _poll(
        lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus"),
        lambda s: s in ("rebooting", "available"),
        timeout_s=300,
        interval_s=5,
    )
    _wait_instance_available(rds, inst_id, timeout_s=1200)
    status = _poll(
        lambda: _apply_status(rds, inst_id, pg_name),
        lambda s: s == "in-sync",
        timeout_s=900,
        interval_s=15,
    )
    assert status == "in-sync", (
        f"after RebootDBInstance the parameter group must return to 'in-sync'; got {status!r}"
    )
    applied = _poll(
        lambda: _setting(host_dial, port_dial, _STATIC_PARAM),
        lambda v: v == _STATIC_VALUE,
        timeout_s=600,
        interval_s=15,
    )
    assert applied == _STATIC_VALUE, (
        f"after the reboot the real engine must report {_STATIC_PARAM}={_STATIC_VALUE}; "
        f"got {applied!r} (the control plane accepted a parameter it never applied)"
    )


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_until_accepted(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",), timeout_s=900,
        )
    )
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
