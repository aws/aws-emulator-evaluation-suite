"""snapshot-restore-data-query-round-trip."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "snapshot-restore-data-query-round-trip"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_dp_snap"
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


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_until_accepted(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A shared-network security group admitting only the in-VPC runner on *port*, tagged at creation."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(
            "account baseline: no shared network VPC for a publicly-accessible RDS data-plane instance"
        )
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


def _sql_connect(engine, host, port, dbname):
    """Open a real SQL connection to an RDS endpoint; a missing driver is a runner prerequisite."""
    if "postgres" in engine:
        try:
            import psycopg
        except ImportError as exc:
            raise RequiredToolMissing(["psycopg"]) from exc
        conn = psycopg.connect(
            host=host, port=int(port), user=_USER, password=_PASS,
            dbname=dbname, connect_timeout=30,
            cursor_factory=psycopg.ClientCursor,
        )
        conn.autocommit = True
        return conn
    try:
        import pymysql
    except ImportError as exc:
        raise RequiredToolMissing(["pymysql"]) from exc
    return pymysql.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        database=dbname, connect_timeout=30, autocommit=True,
    )


def _sql_connect_with_retry(engine, host, port, dbname, *, budget_s=420):
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(engine, host, port, dbname)
        except (AssertionError, RequiredToolMissing):
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"DATAPLANE_UNIMPLEMENTED: could not open a SQL connection to {engine} at "
                    f"{host}:{port} "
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


def _drop_snapshot(rds, snap_id):
    """Snapshot teardown; an already-deleted snapshot is fine."""
    try:
        rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBSnapshotNotFound":
            raise


def _client_error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the ClientError fn() raises; AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message") or "",
        )
    raise AssertionError("expected the call to be rejected, but it succeeded")
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A postgres snapshot restore holds exactly the rows committed before the snapshot, read over SQL,
    and not a row written after it: the snapshot is a point-in-time image of the data."""
    rds = ctx.client("rds")
    engine = "postgres"

    sg_id = _open_sg(ctx, 5432)
    src_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    create = {
        "DBInstanceIdentifier": src_id,
        "Engine": engine,
        "DBInstanceClass": "db.t3.micro",
        "AllocatedStorage": 20,
        "MasterUsername": _USER,
        "MasterUserPassword": _PASS,
        "DBName": _DB,
        "BackupRetentionPeriod": 0,
        "PubliclyAccessible": False,
        "VpcSecurityGroupIds": [sg_id],
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
        "DBSubnetGroupName": subnet_group,
    }
    rds.create_db_instance(**create)
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))

    src = _wait_instance_available(rds, src_id)
    published_port = src["Endpoint"]["Port"]
    assert isinstance(published_port, int) and 0 < published_port < 65536, (
        f"the endpoint port must be an integer in 1..65535, got {published_port!r}"
    )
    src_addr, src_port = ctx.endpoint_host(src["Endpoint"]["Address"], src["Endpoint"]["Port"])

    # --- Data plane: three committed rows in the source database.
    conn = _sql_connect_with_retry(engine, src_addr, src_port, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        rows = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert [tuple(r) for r in rows] == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            f"source database did not return the rows it was given: {rows!r}"
        )
    finally:
        conn.close()

    # --- Snapshot the source, then diverge it so the restore cannot be a live alias.
    snap_id = ctx.unique_name("sim2real-behav-snap-")
    rds.create_db_snapshot(
        DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=src_id, Tags=_MANAGED_TAGS
    )
    ctx.on_cleanup(lambda: _drop_snapshot(rds, snap_id))

    def _snap():
        try:
            return rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBSnapshotNotFound":
                return None
            raise

    snap = _poll(_snap, lambda s: s is not None and s.get("Status") == "available", timeout_s=1800)
    assert snap is not None and snap["Status"] == "available", (
        f"snapshot {snap_id} did not reach 'available'; last {snap!r}"
    )
    assert snap["SnapshotType"] == "manual", (
        f"a CreateDBSnapshot snapshot must be SnapshotType 'manual', got {snap['SnapshotType']!r}"
    )
    assert snap["DBInstanceIdentifier"] == src_id, (
        f"snapshot {snap_id} recorded source {snap['DBInstanceIdentifier']!r}, expected {src_id!r}"
    )
    assert snap.get("Engine") == engine, f"snapshot lost its engine: {snap.get('Engine')!r}"

    conn = _sql_connect_with_retry(engine, src_addr, src_port, _DB)
    try:
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'post-snapshot')")
        rows = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")
        assert int(rows[0][0]) == 4, f"source should now hold 4 rows, got {rows!r}"
    finally:
        conn.close()

    # --- Restore into a NEW instance and read the data back over SQL.
    dst_id = ctx.unique_name("sim2real-behav-rest-")
    rds.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=dst_id,
        DBSnapshotIdentifier=snap_id,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, dst_id))

    dst = _wait_instance_available(rds, dst_id)
    # Its own endpoint: AWS publishes a distinct DNS name; the (Address, Port) pair is the
    # endpoint identity, and the SQL legs below prove the two servers hold separate data.
    dst_ep = (dst["Endpoint"]["Address"], dst["Endpoint"]["Port"])
    src_ep = (src["Endpoint"]["Address"], src["Endpoint"]["Port"])
    assert dst_ep != src_ep, (
        f"the restored instance must have its own endpoint, not the source's ({dst_ep})"
    )
    dst_addr, dst_port = ctx.endpoint_host(dst["Endpoint"]["Address"], dst["Endpoint"]["Port"])
    assert dst["AllocatedStorage"] == 20, (
        f"restore must inherit the snapshot's storage size, got {dst['AllocatedStorage']}"
    )
    assert dst["MasterUsername"] == _USER, (
        f"restore must inherit the master username, got {dst['MasterUsername']!r}"
    )

    conn = _sql_connect_with_retry(engine, dst_addr, dst_port, _DB)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            "the restored database must hold exactly the rows committed BEFORE the snapshot "
            f"(1..3) and not the post-snapshot row 4; got {rows!r}"
        )
        # The restore is writable in its own right, not a read-only replica of the snapshot.
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (99, 'restored-write')")
        rows = _sql_rows(conn, f"SELECT val FROM {_TABLE} WHERE id = 99")
        assert [tuple(r) for r in rows] == [("restored-write",)], (
            f"the restored instance must accept writes; got {rows!r}"
        )
        _sql_rows(conn, f"DELETE FROM {_TABLE} WHERE id = 99")
        rows = _sql_rows(conn, f"SELECT val FROM {_TABLE} WHERE id = 99")
        assert rows == [], f"a deleted row must read back empty; got {rows!r}"
    finally:
        conn.close()

    # --- The source is untouched by the restore: still 4 rows, still available.
    conn = _sql_connect_with_retry(engine, src_addr, src_port, _DB)
    try:
        rows = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")
        assert int(rows[0][0]) == 4, (
            f"restoring must not modify the source database; it now holds {rows!r}"
        )
    finally:
        conn.close()
    src_status = _instance(rds, src_id)["DBInstanceStatus"]
    assert src_status == "available", (
        f"source instance {src_id} must remain 'available' after the restore, got {src_status!r}"
    )

    # --- Delete the restored instance and prove it gone and unusable.
    rds.delete_db_instance(
        DBInstanceIdentifier=dst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    gone = _poll(lambda: _instance(rds, dst_id), lambda i: i is None, timeout_s=2100, interval_s=20)
    assert gone is None, (
        f"restored instance {dst_id} still described after delete; last status "
        f"{gone.get('DBInstanceStatus')!r}"
    )
    code, status, message = _client_error(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=dst_id)
    )
    assert (code, status) == ("DBInstanceNotFound", 404), (
        f"describe deleted instance: expected ('DBInstanceNotFound', 404), got ({code!r}, {status})"
    )
    expected_message = f"DBInstance {dst_id} not found."
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"
    listed = rds.describe_db_instances(
        Filters=[{"Name": "db-instance-id", "Values": [dst_id]}]
    )["DBInstances"]
    assert listed == [], f"filtered describe still lists the deleted instance: {len(listed)} row(s)"
    code, status, message = _client_error(
        lambda: rds.modify_db_instance(
            DBInstanceIdentifier=dst_id, BackupRetentionPeriod=0, ApplyImmediately=True
        )
    )
    assert (code, status) == ("DBInstanceNotFound", 404), (
        f"modify deleted instance: expected ('DBInstanceNotFound', 404), got ({code!r}, {status})"
    )
    expected_message = f"DB instance not found: {dst_id}"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"

    # --- Delete the snapshot and prove it gone and unusable.
    rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    last = _poll(_snap, lambda s: s is None, timeout_s=1800)
    assert last is None, f"snapshot {snap_id} still described after delete: {last.get('Status')!r}"
    code, status, message = _client_error(
        lambda: rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)
    )
    assert (code, status) == ("DBSnapshotNotFound", 404), (
        f"describe deleted snapshot: expected ('DBSnapshotNotFound', 404), got ({code!r}, {status})"
    )
    expected_message = f"DBSnapshot not found: {snap_id}"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"
    manual = []
    pages = rds.get_paginator("describe_db_snapshots").paginate(
        DBInstanceIdentifier=src_id, SnapshotType="manual"
    )
    for page in pages:
        manual.extend(s["DBSnapshotIdentifier"] for s in page["DBSnapshots"])
    assert snap_id not in manual, "the source's manual snapshot listing still has the deleted snapshot"
    ghost_id = ctx.unique_name("sim2real-behav-rest-")
    ctx.on_cleanup(lambda: _delete_instance(rds, ghost_id))
    code, status, message = _client_error(
        lambda: rds.restore_db_instance_from_db_snapshot(
            DBInstanceIdentifier=ghost_id,
            DBSnapshotIdentifier=snap_id,
            DBInstanceClass="db.t3.micro",
            Tags=_MANAGED_TAGS,
            DBSubnetGroupName=subnet_group,
        )
    )
    assert (code, status) == ("DBSnapshotNotFound", 404), (
        f"restore from deleted snapshot: expected ('DBSnapshotNotFound', 404), got ({code!r}, {status})"
    )
    expected_message = f"DBSnapshot not found: {snap_id}"
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"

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
