"""snaprestore-final-snapshot-on-delete-restores-rows."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snaprestore-final-snapshot-on-delete-restores-rows"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_snaprestore_final"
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


def _wait_instance_available(rds, inst_id, *, timeout_s=900):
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


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_until_accepted(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A security group in the shared network admitting only the in-VPC runner on *port*, tagged at creation."""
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
    """Open a real postgres connection to an RDS endpoint."""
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


def _snapshot(rds, snap_id):
    """DescribeDBSnapshots for one id, or None when it does not exist."""
    try:
        return rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBSnapshotNotFound":
            return None
        raise


def _drop_snapshot(rds, snap_id):
    """Snapshot teardown, retried while the snapshot is still being created."""
    _delete_until_accepted(
        lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id),
        ("InvalidDBSnapshotState",), ("DBSnapshotNotFound",), timeout_s=600,
    )
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """The final snapshot DeleteDBInstance takes holds the rows committed to the database and restores
    them into a working database after the source instance is gone."""
    rds = ctx.client("rds")
    version = _default_engine_version(rds, "postgres")

    sg_id = _open_sg(ctx, 5432)

    src_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    create = {
        "DBInstanceIdentifier": src_id,
        "Engine": "postgres",
        "DBInstanceClass": "db.t3.micro",
        "AllocatedStorage": 20,
        "MasterUsername": _USER,
        "MasterUserPassword": _PASS,
        "DBName": _DB,
        # 0 = no automated backups: this check is about the FINAL snapshot, and an automated
        # backup would outlive the instance as a billable artifact.
        "BackupRetentionPeriod": 0,
        "PubliclyAccessible": False,
        "VpcSecurityGroupIds": [sg_id],
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
        "DBSubnetGroupName": subnet_group,
    }
    if version:
        create["EngineVersion"] = version
    rds.create_db_instance(**create)
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))

    src = _wait_instance_available(rds, src_id)
    src_addr = src["Endpoint"]["Address"]
    src_addr_dial, src_port_dial = ctx.endpoint_host(src_addr, int(src["Endpoint"]["Port"]))

    # --- Data plane: three committed rows, read back, so the data provably exists pre-delete.
    conn = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            f"source database did not return the rows it was given: {rows!r}"
        )
    finally:
        conn.close()

    # --- Destroy the source, asking RDS for the last-chance backup on the way out.
    final_snap_id = ctx.unique_name("sim2real-behav-final-")
    rds.delete_db_instance(
        DBInstanceIdentifier=src_id,
        SkipFinalSnapshot=False,
        FinalDBSnapshotIdentifier=final_snap_id,
    )
    ctx.on_cleanup(lambda: _drop_snapshot(rds, final_snap_id))

    snap = _poll(
        lambda: _snapshot(rds, final_snap_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=1200,
    )
    assert snap is not None, (
        f"DeleteDBInstance(FinalDBSnapshotIdentifier={final_snap_id!r}) never created a snapshot; "
        "the last-chance backup does not exist"
    )
    assert snap["Status"] == "available", (
        f"final snapshot {final_snap_id} did not reach 'available' within 1200s; "
        f"last status {snap['Status']!r}"
    )
    assert snap["SnapshotType"] == "manual", (
        f"a final snapshot must be SnapshotType 'manual', got {snap['SnapshotType']!r}"
    )
    assert snap["DBInstanceIdentifier"] == src_id, (
        f"final snapshot {final_snap_id} recorded source {snap['DBInstanceIdentifier']!r}, "
        f"expected {src_id!r}"
    )
    assert snap["Engine"] == "postgres", (
        f"final snapshot lost its engine: {snap['Engine']!r}"
    )

    # --- Restore the final snapshot into a NEW instance and read the data back over SQL.
    #     The restore is issued WITHOUT first waiting for the source to finish deleting: the wait
    #     is pure cost, and the source is asserted gone below, before any row is read. Overlapping
    #     the two keeps this check inside the 1800s ceiling the Probe re-validates rds under.
    dst_id = ctx.unique_name("sim2real-behav-rest-")
    rds.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=dst_id,
        DBSnapshotIdentifier=final_snap_id,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, dst_id))

    dst = _wait_instance_available(rds, dst_id)
    dst_addr = dst["Endpoint"]["Address"]
    assert dst_addr != src_addr, (
        f"the restored instance must have its own endpoint address, not the destroyed source's "
        f"({dst_addr!r})"
    )
    assert dst["AllocatedStorage"] == 20, (
        f"the restore must inherit the snapshot's storage size, got {dst['AllocatedStorage']!r}"
    )
    assert dst["MasterUsername"] == _USER, (
        f"the restore must inherit the master username, got {dst['MasterUsername']!r}"
    )
    dst_addr_dial, dst_port_dial = ctx.endpoint_host(dst_addr, int(dst["Endpoint"]["Port"]))

    # --- The source is GONE, asserted BEFORE a single row is read. This is what makes the SQL
    #     result below evidence about the snapshot: the rows cannot be served by the original
    #     database, because there is no longer one. The poll is normally satisfied on its first
    #     call, since the restore above already took minutes.
    gone = _poll(lambda: _instance(rds, src_id), lambda i: i is None, timeout_s=600, interval_s=20)
    assert gone is None, (
        f"source instance {src_id} still exists after the final-snapshot delete; last status "
        f"{gone.get('DBInstanceStatus')!r} — the rows read below could not be attributed to the snapshot"
    )

    conn = _sql_connect_with_retry(dst_addr_dial, dst_port_dial, _DB)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            "the database restored from the FINAL snapshot must hold exactly the rows committed "
            f"before the source was deleted; got {rows!r}"
        )
        # A restore is a real database, not a read-only image of a backup.
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (99, 'restored-write')")
        written = [tuple(r) for r in _sql_rows(conn, f"SELECT val FROM {_TABLE} WHERE id = 99")]
        assert written == [("restored-write",)], (
            f"the restored instance must accept writes; got {written!r}"
        )
    finally:
        conn.close()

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
