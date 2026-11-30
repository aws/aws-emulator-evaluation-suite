"""log-file-portion-contains-the-statement-the-engine-executed."""

from __future__ import annotations

import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-contains-the-statement-the-engine-executed"
GROUP = 'logging'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "log-statement-round-trip"},
]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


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
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_in_sync(rds, inst_id, *, timeout_s=1080, ctx=None):
    """Poll a DB instance to 'available' AND its parameter group to 'in-sync'.

    An instance can be `available` while its parameter group is still `applying`.
    """
    def _ready(i):
        if i is None or i.get("DBInstanceStatus") != "available":
            return False
        groups = i.get("DBParameterGroups") or []
        return bool(groups) and all(g.get("ParameterApplyStatus") == "in-sync" for g in groups)

    inst = _poll(lambda: _instance(rds, inst_id), _ready, timeout_s=timeout_s)
    if not _ready(inst) and ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"DB instance {inst_id} available and in-sync: the run budget ended first; not graded")
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s:.0f}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    statuses = [g.get("ParameterApplyStatus") for g in inst.get("DBParameterGroups") or []]
    assert statuses and all(s == "in-sync" for s in statuses), (
        f"the custom parameter group never reached 'in-sync' on {inst_id} within {timeout_s:.0f}s; "
        f"apply statuses {statuses!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Instance teardown, retried so a throttle does not leak a billable instance; raises on failure."""
    deadline = time.monotonic() + max(wait_s, 300)
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id,
                SkipFinalSnapshot=True,
                DeleteAutomatedBackups=True,
            )
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"db instance {inst_id} was not deleted: {exc!r}") from exc
            time.sleep(2)
    if wait_s:
        last = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if last is not None:
            raise RuntimeError(
                f"db instance {inst_id} was not deleted: still {last.get('DBInstanceStatus')!r} after {wait_s}s")


def _delete_parameter_group(rds, pg_name, *, timeout_s=300):
    """Delete a DB parameter group, retrying while a deleting instance still references it."""
    _delete_when_released(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",), timeout_s=timeout_s,
    )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_when_released(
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
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _user_parameter(rds, pg_name, name):
    """The user-set value of one parameter in a group, from a paginated describe."""
    for page in rds.get_paginator("describe_db_parameters").paginate(
        DBParameterGroupName=pg_name, Source="user"
    ):
        for param in page.get("Parameters", []):
            if param.get("ParameterName") == name:
                return param
    return None


def _log_files(rds, inst_id):
    """Every log file RDS reports for the instance, paginated."""
    files = []
    for page in rds.get_paginator("describe_db_log_files").paginate(
        DBInstanceIdentifier=inst_id
    ):
        files += page.get("DescribeDBLogFiles", [])
    return files


def _download_log(rds, inst_id, log_name):
    """The whole of one log file, followed across Marker until AdditionalDataPending is False."""
    marker = "0"
    chunks: list[str] = []
    for _ in range(200):
        resp = rds.download_db_log_file_portion(
            DBInstanceIdentifier=inst_id, LogFileName=log_name, Marker=marker
        )
        chunks.append(resp.get("LogFileData") or "")
        if not resp.get("AdditionalDataPending"):
            break
        nxt = resp.get("Marker")
        if not nxt or nxt == marker:
            break
        marker = nxt
    return "".join(chunks)


def _pg_connect(host, port, dbname):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, *, budget_s=420, ctx=None):
    """_pg_connect with retry: a just-available endpoint refuses connections briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"SQL connection to {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
                    f"{budget_s:.0f}s: {last!r}"
                ) from last
            time.sleep(2)


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """With log_statement=all from a custom parameter group, DownloadDBLogFilePortion must return
    log text containing the verbatim statement just executed, and not a marker never executed.
    """
    rds = ctx.client("rds")
    # postgres, not MySQL: MySQL writes the general log to a table by default.
    engine = "postgres"
    ver = _default_engine_version(rds, engine)
    version = ver["EngineVersion"]
    family = ver["DBParameterGroupFamily"]
    klass = _orderable_class(rds, engine, version)

    marker = f"sim2real-marker-{uuid.uuid4().hex}"
    absent_marker = f"sim2real-never-executed-{uuid.uuid4().hex}"

    sg_id = _open_sg(ctx, 5432)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real log_statement=all",
        Tags=_TAGS,
    )
    # Registered before the instance so LIFO teardown deletes the instance first.
    ctx.on_cleanup(lambda: _delete_parameter_group(rds, pg_name))
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {"ParameterName": "log_statement", "ParameterValue": "all",
             "ApplyMethod": "immediate"},
            {"ParameterName": "log_min_duration_statement", "ParameterValue": "0",
             "ApplyMethod": "immediate"},
        ],
    )
    stored = _user_parameter(rds, pg_name, "log_statement")
    assert stored is not None and stored.get("ParameterValue") == "all", (
        f"the parameter group does not hold log_statement=all: {stored!r}"
    )

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=900))

    inst = _wait_instance_in_sync(rds, inst_id, timeout_s=_budget_s(ctx, 1080), ctx=ctx)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

    conn = _pg_connect_with_retry(addr_dial, port_dial, _DB, budget_s=_budget_s(ctx, 420), ctx=ctx)
    try:
        applied = _sql_rows(conn, "SHOW log_statement")
        assert applied == [("all",)], (
            f"log_statement did not reach the ENGINE from the parameter group: SHOW log_statement "
            f"returns {applied!r}"
        )
        got = _sql_rows(conn, f"SELECT '{marker}' AS marker")
        assert got == [(marker,)], (
            f"the statement whose log entry is the subject of this check did not run: {got!r}"
        )
        # A second statement so the marker is not the very last line in a partially-flushed buffer.
        _sql_rows(conn, "SELECT pg_sleep(0)")
    finally:
        conn.close()

    # postgres flushes its log asynchronously, so poll until the marker appears.
    log_text = ""
    names: list[str] = []
    log_budget_s = _budget_s(ctx, 600)
    deadline = time.monotonic() + log_budget_s
    while True:
        files = _log_files(rds, inst_id)
        names = sorted(f["LogFileName"] for f in files)
        sized = [f for f in files if (f.get("Size") or 0) > 0]
        log_text = "".join(_download_log(rds, inst_id, f["LogFileName"]) for f in sized)
        if marker in log_text:
            break
        if time.monotonic() >= deadline and _budget_spent(ctx):
            raise TimeoutError(f"{marker!r} in the RDS log: the run budget ended first; not graded")
        assert time.monotonic() < deadline, (
            f"the statement carrying {marker!r} was executed successfully but never appeared in "
            f"any downloaded RDS log file within {log_budget_s:.0f}s; {len(sized)} of {len(files)} files had "
            f"bytes and {len(log_text)} characters of log were read (files: {names!r})"
        )
        time.sleep(2)

    assert marker in log_text, (
        f"the executed statement never appeared in the downloaded log ({len(log_text)} characters "
        f"of log read from {names!r})"
    )
    assert absent_marker not in log_text, (
        f"the downloaded log contains a marker string that was never executed against the engine: "
        f"{absent_marker!r} — the log content is not derived from what the client ran"
    )
    files = _log_files(rds, inst_id)
    assert any((f.get("Size") or 0) > 0 for f in files), (
        f"no log file RDS reports for the instance has any bytes, yet a statement was logged: "
        f"{files!r}"
    )
    assert any(f["LogFileName"].startswith("error/postgresql") for f in files), (
        f"postgres must expose its server log under error/postgresql*; RDS lists {names!r}"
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
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=300.0, interval_s=2.0,
                          settled=None):
    """Delete, retrying while a resource that is being deleted still uses it; done on a gone code
    or once settled() holds after a busy code, other errors raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
