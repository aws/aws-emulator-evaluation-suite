"""e2e-snapshot-lifecycle."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-snapshot-lifecycle"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

# Marks the case "the API provisioned a DB but nothing listens": an available instance whose SQL
# endpoint accepts no connection fails the data-plane contract.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

ERR_DB_SNAPSHOT_NOT_FOUND = "DBSnapshotNotFound"

_DB = "sim2real"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_e2e_snap"
_MANAGED_TAGS = [{"Key": "sim2real:managed", "Value": "true"}]


# ===== helpers =====

def _wait_instance_available(rds, inst_id, timeout_s=1800) -> dict:
    """Poll a DB instance to 'available' and return its describe payload."""
    deadline = time.monotonic() + timeout_s
    while True:
        inst = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
        status = inst["DBInstanceStatus"]
        if status == "available":
            return inst
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
                f"last status {status!r}"
            )
        time.sleep(2)


def _wait_snapshot_available(rds, snap_id, timeout_s=1800) -> dict:
    """Poll a DB snapshot to 'available' and return its describe payload."""
    deadline = time.monotonic() + timeout_s
    while True:
        snap = rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]
        status = snap["Status"]
        if status == "available":
            return snap
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"snapshot {snap_id} did not reach 'available' within {timeout_s}s; "
                f"last status {status!r}"
            )
        time.sleep(2)


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS e2e snapshot lifecycle connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id), "DependencyViolation"))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _sql_connect_with_retry(host, port, budget_s=420):
    """Open a real MySQL connection, retrying: a just-available endpoint refuses briefly."""
    import pymysql

    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return pymysql.connect(
                host=host, port=int(port), user=_USER, password=_PASS,
                database=_DB, connect_timeout=30, autocommit=True,
            )
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: could not open a SQL connection to mysql at "
                    f"{host}:{port} within {budget_s}s: {last!r} -- an RDS instance that reports "
                    "available must accept SQL connections on its endpoint"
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


def _best_effort_delete_instance(rds, inst_id):
    """Best-effort teardown for an instance that should not exist but might, if a target
    incorrectly honored a restore from an already-deleted snapshot."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True,
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """A MySQL snapshot restore holds exactly the rows committed before the snapshot, read over SQL,
    so the snapshot is a point-in-time image; a deleted snapshot then answers DBSnapshotNotFound to
    both describe and restore."""
    rds = ctx.client("rds")
    import pymysql  # noqa: F401

    sg_id = _open_sg(ctx, 3306)

    orig_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=orig_id,
        Engine="mysql",
        EngineVersion="8.0",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(
        DBInstanceIdentifier=orig_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True))
    src = _wait_instance_available(rds, orig_id)
    src_addr = src["Endpoint"]["Address"]
    src_port = src["Endpoint"]["Port"]
    src_addr_dial, src_port_dial = ctx.endpoint_host(src_addr, int(src_port))

    conn = _sql_connect_with_retry(src_addr_dial, src_port_dial)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val VARCHAR(64) NOT NULL)")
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

    snap_id = ctx.unique_name("sim2real-behav-snap-")
    rds.create_db_snapshot(
        DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=orig_id, Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_cleanup(
        lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id), gone_codes=("DBSnapshotNotFound",)
    ))

    resp = rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)
    assert len(resp["DBSnapshots"]) == 1, (
        f"expected exactly one snapshot for {snap_id}, got {len(resp['DBSnapshots'])}"
    )
    assert resp["DBSnapshots"][0]["DBInstanceIdentifier"] == orig_id, (
        f"snapshot {snap_id} recorded source "
        f"{resp['DBSnapshots'][0]['DBInstanceIdentifier']!r}, expected {orig_id!r}"
    )

    snap = _wait_snapshot_available(rds, snap_id)
    assert snap["Status"] == "available", f"snapshot {snap_id} status {snap['Status']!r}"

    conn = _sql_connect_with_retry(src_addr_dial, src_port_dial)
    try:
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'post-snapshot')")
        rows = _sql_rows(conn, f"SELECT COUNT(*) FROM {_TABLE}")
        assert int(rows[0][0]) == 4, f"source should now hold 4 rows, got {rows!r}"
    finally:
        conn.close()

    # Restore into a NEW instance and read the data back over SQL.
    restored_id = ctx.unique_name("sim2real-behav-inst-")
    rds.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=restored_id,
        DBSnapshotIdentifier=snap_id,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(
        DBInstanceIdentifier=restored_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True))
    dst = _wait_instance_available(rds, restored_id)
    dst_addr = dst["Endpoint"]["Address"]
    dst_port = dst["Endpoint"]["Port"]
    dst_addr_dial, dst_port_dial = ctx.endpoint_host(dst_addr, int(dst_port))

    assert dst["Engine"] == "mysql", f"restore changed engine to {dst['Engine']!r}"
    assert dst_addr != src_addr, f"restored instance reused the source endpoint {dst_addr}"

    conn = _sql_connect_with_retry(dst_addr_dial, dst_port_dial)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            "the restored database must hold exactly the rows committed BEFORE the snapshot "
            f"(1..3) and not the post-snapshot row 4; got {rows!r}"
        )
    finally:
        conn.close()

    # Delete the snapshot: prove it gone, then prove it unusable.
    rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    code = message = None
    try:
        rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        message = exc.response.get("Error", {}).get("Message")
    assert code == ERR_DB_SNAPSHOT_NOT_FOUND, (
        f"expected {ERR_DB_SNAPSHOT_NOT_FOUND} describing a deleted snapshot, got {code!r}"
    )
    assert message == f"DBSnapshot not found: {snap_id}", message

    ghost_id = ctx.unique_name("sim2real-behav-inst-")
    ctx.on_cleanup(lambda: _best_effort_delete_instance(rds, ghost_id))
    code = message = None
    try:
        rds.restore_db_instance_from_db_snapshot(
            DBInstanceIdentifier=ghost_id, DBSnapshotIdentifier=snap_id,
                                           DBSubnetGroupName=subnet_group,
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        message = exc.response.get("Error", {}).get("Message")
    assert code == ERR_DB_SNAPSHOT_NOT_FOUND, (
        f"restoring from a deleted snapshot must fail {ERR_DB_SNAPSHOT_NOT_FOUND}, got {code!r}"
    )
    assert message == f"DBSnapshot not found: {snap_id}", message


def _retry_cleanup(fn, *retry_codes, gone_codes=(), timeout_s=900.0, interval_s=20.0):
    """A teardown call, retried while AWS answers a dependency code; an already-gone resource is done."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return None
            if code not in retry_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
