"""point-in-time-restore-data-query-round-trip."""

from __future__ import annotations

import secrets
import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "point-in-time-restore-data-query-round-trip"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

# The minimum retention that enables PITR at all, and the value the window's lower-bound
# refusal message must attribute the bound to.
_RETENTION_DAYS = 1
_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_dp_pitr"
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


def _utc_seconds(when):
    """A timestamp as RDS writes it into a refusal: UTC, whole seconds, ``Z``."""
    return when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _client_error(fn):
    """Call fn(); return the ClientError it raised, or None if it returned normally."""
    try:
        fn()
    except ClientError as exc:
        return exc
    return None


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


def _delete_until_accepted(delete, busy_code, gone_code, *, timeout_s, settled=None):
    """Issue a teardown delete: done on gone_code, or on busy_code once settled() holds; busy_code
    is retried every 2 s to the deadline and every other error raised."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == gone_code:
                return
            if code != busy_code:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Delete an instance with no final snapshot, optionally waiting until it is gone so its
    security group can be released."""
    deadline = time.monotonic() + max(wait_s, 300)
    _delete_until_accepted(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "InvalidDBInstanceState", "DBInstanceNotFound", timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"db instance {inst_id} still {left.get('DBInstanceStatus')!r} after {wait_s}s"
            )


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_until_accepted(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        "DependencyViolation", "InvalidGroup.NotFound", timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A security group in the shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _subnet_group(ctx, rds):
    """A DB subnet group over the shared network's private subnets, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, name))
    return name


def _delete_subnet_group(rds, name, *, timeout_s=600):
    """Delete a DB subnet group, retrying while a deleting DB instance still holds it."""
    _delete_until_accepted(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        "InvalidDBSubnetGroupStateFault", "DBSubnetGroupNotFoundFault", timeout_s=timeout_s,
    )


def _default_engine_version(rds, engine):
    """The engine's current default version, or None when the catalog is unavailable."""
    try:
        versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
            "DBEngineVersions", []
        )
    except ClientError:
        return None
    return versions[0]["EngineVersion"] if versions else None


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
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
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
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RestoreDBInstanceToPointInTime from an open LatestRestorableTime window yields a distinct
    instance holding the rows committed before it, read over SQL; out-of-window and malformed
    restore requests are refused and the source instance is left untouched."""
    rds = ctx.client("rds")
    version = _default_engine_version(rds, "postgres")

    sg_id = _open_sg(ctx, 5432)
    subnet_group = _subnet_group(ctx, rds)
    src_id = ctx.unique_name("sim2real-behav-inst-")
    create = {
        "DBInstanceIdentifier": src_id,
        "Engine": "postgres",
        "DBInstanceClass": "db.t3.micro",
        "AllocatedStorage": 20,
        "MasterUsername": _USER,
        "MasterUserPassword": _PASS,
        "DBName": _DB,
        # PITR requires automated backups; 1 day is the minimum that enables the window.
        "BackupRetentionPeriod": _RETENTION_DAYS,
        "PubliclyAccessible": False,
        "VpcSecurityGroupIds": [sg_id],
        "DBSubnetGroupName": subnet_group,
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
    }
    if version:
        create["EngineVersion"] = version
    rds.create_db_instance(**create)
    # No wait_s here: ctx.run_cleanups() runs every registered cleanup LIFO in ONE thread under a
    # single 60s budget (DEFAULT_CLEANUP_TIMEOUT_S in SimParity's harness). A synchronous wait_s
    # here would block that thread and starve the SG cleanup below it in LIFO order of ever
    # running at all -- issue the delete and move on; _delete_sg already retries through the
    # DependencyViolation while the instance is still detaching.
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))

    src = _wait_instance_available(rds, src_id)
    assert src["BackupRetentionPeriod"] == _RETENTION_DAYS, (
        "the instance must report the retention period it was created with; got "
        f"{src['BackupRetentionPeriod']!r} — PITR is impossible without automated backups"
    )
    src_addr = src["Endpoint"]["Address"]
    src_addr_dial, src_port_dial = ctx.endpoint_host(src_addr, int(src["Endpoint"]["Port"]))

    # --- Data plane: commit a marker row that the restore must contain.
    conn = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, marker TEXT NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, marker) VALUES (1, 'before-window')")
        rows = _sql_rows(conn, f"SELECT marker FROM {_TABLE} WHERE id = 1")
        assert [tuple(r) for r in rows] == [("before-window",)], (
            f"source database did not accept the marker row: {rows!r}"
        )
    finally:
        conn.close()
    written_at = time.time()

    # --- LatestRestorableTime must open, and must advance past the write.
    latest = _poll(
        lambda: (_instance(rds, src_id) or {}).get("LatestRestorableTime"),
        lambda t: t is not None and t.timestamp() >= written_at,
        timeout_s=2400,
        interval_s=30,
    )
    assert latest is not None, (
        "DescribeDBInstances never reported a LatestRestorableTime for an instance with "
        "BackupRetentionPeriod=1; without it point-in-time recovery cannot work at all"
    )
    assert latest.timestamp() >= written_at, (
        "LatestRestorableTime must advance past a committed write before that write is "
        f"recoverable; it is stuck at {latest.isoformat()} (write was at {written_at})"
    )
    # --- The recovery window's LOWER bound is enforced, and the refusal names it.
    # A new instance reports no EarliestRestorableTime until its first automated snapshot, so the
    # lower bound is asserted through the RestoreDBInstanceToPointInTime refusal that names it.
    earliest = (_instance(rds, src_id) or {}).get("EarliestRestorableTime")
    if earliest is not None:
        # Present only once the first automated backup has landed; when it is there it must be
        # ordered against the upper bound.
        assert earliest <= latest, (
            f"the recovery window must be ordered: earliest {earliest.isoformat()} is after "
            f"latest {latest.isoformat()}"
        )

    too_early = latest - datetime.timedelta(days=2)
    # The refusal names the window's bounds as the instance's own LatestRestorableTime (minus the
    # retention period for the lower bound), so it is re-read right before each refused call.
    bound = (_instance(rds, src_id) or {}).get("LatestRestorableTime") or latest
    exc = _client_error(
        lambda: rds.restore_db_instance_to_point_in_time(
            SourceDBInstanceIdentifier=src_id,
            TargetDBInstanceIdentifier=ctx.unique_name("sim2real-behav-tooearly-"),
            RestoreTime=too_early,
            DBInstanceClass="db.t3.micro",
            DeletionProtection=False,
        )
    )
    assert exc is not None, (
        f"RestoreDBInstanceToPointInTime to {too_early.isoformat()} -- two days before "
        f"LatestRestorableTime, on an instance with BackupRetentionPeriod={_RETENTION_DAYS} -- was "
        f"ACCEPTED; the recovery window's lower bound must be enforced"
    )
    assert exc.response.get("Error", {}).get("Code") == "InvalidParameterValue", (
        f"a RestoreTime before the recovery window must be InvalidParameterValue; got "
        f"{exc.response.get('Error', {}).get('Code')!r}"
    )
    early_msg = exc.response.get("Error", {}).get("Message") or ""
    lower = _utc_seconds(bound - datetime.timedelta(days=_RETENTION_DAYS))
    expected_early = (
        f"The specified instance cannot be restored to a time earlier than {lower} because its "
        f"backup retention period is set to {_RETENTION_DAYS} days."
    )
    assert early_msg == expected_early, (
        f"the refusal must state the window's lower bound (LatestRestorableTime minus the "
        f"{_RETENTION_DAYS}-day retention) and attribute it to the retention period; expected "
        f"{expected_early!r}, got {early_msg!r}"
    )

    # ... and the UPPER bound too, from the same source instance. Also free.
    too_late = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=6)
    bound = (_instance(rds, src_id) or {}).get("LatestRestorableTime") or latest
    exc = _client_error(
        lambda: rds.restore_db_instance_to_point_in_time(
            SourceDBInstanceIdentifier=src_id,
            TargetDBInstanceIdentifier=ctx.unique_name("sim2real-behav-toolate-"),
            RestoreTime=too_late,
            DBInstanceClass="db.t3.micro",
            DeletionProtection=False,
        )
    )
    assert exc is not None, (
        f"RestoreDBInstanceToPointInTime to {too_late.isoformat()}, six hours in the FUTURE, was "
        f"ACCEPTED"
    )
    assert exc.response.get("Error", {}).get("Code") == "InvalidParameterValue", (
        f"a RestoreTime after LatestRestorableTime must be InvalidParameterValue; got "
        f"{exc.response.get('Error', {}).get('Code')!r}"
    )
    late_msg = exc.response.get("Error", {}).get("Message") or ""
    expected_late = (
        f"The specified instance cannot be restored to a time later than {_utc_seconds(bound)}."
    )
    assert late_msg == expected_late, (
        f"the refusal must state the window's upper bound, the instance's LatestRestorableTime; "
        f"expected {expected_late!r}, got {late_msg!r}"
    )

    # ... and the target point must be named EXACTLY ONCE: RestoreTime and
    # UseLatestRestorableTime are mutually exclusive AND jointly required. Pure validation, free.
    # Both messages are the AWS wording; the prose names the parameter "UseLatestRestoreTime" while
    # the wire member is UseLatestRestorableTime.
    for label, extra, expected_combo in (
        (
            "neither RestoreTime nor UseLatestRestorableTime",
            {},
            "If UseLatestRestoreTime is not true, the RestoreTime parameter must be specified.",
        ),
        (
            "both RestoreTime and UseLatestRestorableTime",
            {"UseLatestRestorableTime": True, "RestoreTime": latest},
            "If UseLatestRestoreTime is true, the RestoreTime parameter must be omitted.",
        ),
    ):
        exc = _client_error(
            lambda extra=extra: rds.restore_db_instance_to_point_in_time(
                SourceDBInstanceIdentifier=src_id,
                TargetDBInstanceIdentifier=ctx.unique_name("sim2real-behav-badcombo-"),
                DBInstanceClass="db.t3.micro",
                DeletionProtection=False,
                **extra,
            )
        )
        assert exc is not None, f"{label}: RestoreDBInstanceToPointInTime was ACCEPTED"
        assert exc.response.get("Error", {}).get("Code") == "InvalidParameterCombination", (
            f"{label}: expected InvalidParameterCombination, got "
            f"{exc.response.get('Error', {}).get('Code')!r}"
        )
        combo_msg = exc.response.get("Error", {}).get("Message") or ""
        assert combo_msg == expected_combo, (
            f"{label}: the refusal must say which way the combination is wrong so the two cases "
            f"are distinguishable; expected {expected_combo!r}, got {combo_msg!r}"
        )

    # --- Restore to the latest restorable point under a NEW identifier.
    dst_id = ctx.unique_name("sim2real-behav-pitr-")
    rds.restore_db_instance_to_point_in_time(
        SourceDBInstanceIdentifier=src_id,
        TargetDBInstanceIdentifier=dst_id,
        UseLatestRestorableTime=True,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
    )
    # Same reasoning as the source's cleanup above: no wait_s, so this delete is issued
    # immediately instead of starving the cleanups registered before it.
    ctx.on_cleanup(lambda: _delete_instance(rds, dst_id))

    dst = _wait_instance_available(rds, dst_id)
    assert dst["Endpoint"]["Address"] != src_addr, (
        "a PITR restore is a separate instance and must get its own endpoint address, not "
        f"the source's ({dst['Endpoint']['Address']})"
    )
    assert dst["Engine"] == "postgres", f"restore lost its engine: {dst['Engine']!r}"
    assert dst["AllocatedStorage"] == 20, (
        f"restore must inherit the source's storage size, got {dst['AllocatedStorage']}"
    )
    assert dst["MasterUsername"] == _USER, (
        f"restore must inherit the source's MasterUsername, got {dst['MasterUsername']!r}"
    )
    assert not dst.get("ReadReplicaSourceDBInstanceIdentifier"), (
        "a PITR restore is an independent instance, not a replica of the source; it reports "
        f"ReadReplicaSourceDBInstanceIdentifier={dst.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    dst_address_dial, dst_port_dial = ctx.endpoint_host(dst["Endpoint"]["Address"], int(dst["Endpoint"]["Port"]))

    # --- The restored database must really contain the pre-window data.
    conn = _sql_connect_with_retry(dst_address_dial, dst_port_dial, _DB)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, marker FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "before-window")], (
            "the point-in-time restore must contain the row committed before "
            f"LatestRestorableTime; got {rows!r} — the restore is a metadata copy, not a "
            "recovered database"
        )
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, marker) VALUES (2, 'after-restore')")
        rows = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")
        assert int(rows[0][0]) == 2, (
            f"the restored instance must be independently writable; got {rows!r}"
        )
    finally:
        conn.close()

    # --- The source must be untouched by the restore.
    conn = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, marker FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "before-window")], (
            "writing to the PITR restore must not be visible in the source database; the "
            f"source now holds {rows!r} — the two instances share storage"
        )
    finally:
        conn.close()
    assert (_instance(rds, src_id) or {}).get("DBInstanceStatus") == "available", (
        "the source instance must stay available throughout a point-in-time restore"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
