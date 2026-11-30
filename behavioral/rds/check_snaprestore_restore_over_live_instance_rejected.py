"""snaprestore-restore-over-live-instance-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snaprestore-restore-over-live-instance-rejected"
GROUP = 'overly_permissive'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_snaprestore_live"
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


def _error_detail(fn):
    """The AWS error (code, message) raised by fn(). Raises when fn() unexpectedly SUCCEEDS.

    Never returns a falsy sentinel on success: a target that accepts input real AWS rejects is
    the strongest possible signal and must not be reduced to an error-code mismatch.
    """
    try:
        fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(
        "the call was ACCEPTED, but real AWS rejects it — this is an over-permissiveness defect, "
        "not an error-code difference"
    )
# ===== end helpers =====


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RestoreDBInstanceFromDBSnapshot into the identifier of a live instance is refused with
    DBInstanceAlreadyExists and leaves every row of that live database in place."""
    rds = ctx.client("rds")
    version = _default_engine_version(rds, "postgres")

    sg_id = _open_sg(ctx, 5432)

    live_id = ctx.unique_name("sim2real-behav-live-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    create = {
        "DBInstanceIdentifier": live_id,
        "Engine": "postgres",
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
    if version:
        create["EngineVersion"] = version
    rds.create_db_instance(**create)
    ctx.on_cleanup(lambda: _delete_instance(rds, live_id))

    live = _wait_instance_available(rds, live_id)
    live_addr = live["Endpoint"]["Address"]
    live_port = live["Endpoint"]["Port"]
    live_addr_dial, live_port_dial = ctx.endpoint_host(live_addr, int(live_port))
    live_resource_id = live["DbiResourceId"]

    # --- Full valid setup: three committed rows in the live database.
    conn = _sql_connect_with_retry(live_addr_dial, live_port_dial, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            f"live database did not return the rows it was given: {rows!r}"
        )
    finally:
        conn.close()

    snap_id = ctx.unique_name("sim2real-behav-snap-")
    rds.create_db_snapshot(
        DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=live_id, Tags=_MANAGED_TAGS
    )
    ctx.on_cleanup(lambda: _drop_snapshot(rds, snap_id))

    snap = _poll(
        lambda: _snapshot(rds, snap_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=1200,
    )
    assert snap is not None, f"snapshot {snap_id} was never created"
    assert snap["Status"] == "available", (
        f"snapshot {snap_id} did not reach 'available' within 1200s; last status {snap['Status']!r}"
    )

    # --- Diverge the live database from the snapshot by exactly one known row. A clobber can now
    #     be detected: the snapshot cannot possibly contain row 4.
    conn = _sql_connect_with_retry(live_addr_dial, live_port_dial, _DB)
    try:
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'post-snapshot')")
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma"), (4, "post-snapshot")], (
            f"live database should hold four rows after the post-snapshot write; got {rows!r}"
        )
    finally:
        conn.close()

    # --- Break exactly one thing: aim the restore at the LIVE instance's own identifier.
    code, message = _error_detail(
        lambda: rds.restore_db_instance_from_db_snapshot(
            DBInstanceIdentifier=live_id,
            DBSnapshotIdentifier=snap_id,
            DBInstanceClass="db.t3.micro",
            PubliclyAccessible=False,
            VpcSecurityGroupIds=[sg_id],
            DeletionProtection=False,
            Tags=_MANAGED_TAGS,
            DBSubnetGroupName=subnet_group,
        )
    )
    assert code == "DBInstanceAlreadyExists", (
        f"restoring a snapshot onto the identifier of a live DB instance must be rejected with "
        f"DBInstanceAlreadyExists, got {code!r}"
    )
    assert message == "DB instance already exists", (
        f"expected the message 'DB instance already exists', got {message!r}"
    )

    # --- Effect absent, observation 1: the live instance was not replaced.
    after = _instance(rds, live_id)
    assert after is not None, (
        f"the live instance {live_id} no longer exists after a REJECTED restore — the rejected "
        "call destroyed it"
    )
    assert after["DBInstanceStatus"] == "available", (
        f"the live instance must remain 'available' after a rejected restore, got "
        f"{after['DBInstanceStatus']!r}"
    )
    assert after["DbiResourceId"] == live_resource_id, (
        f"the live instance must be the SAME instance after a rejected restore; DbiResourceId "
        f"changed from {live_resource_id!r} to {after['DbiResourceId']!r} — it was replaced"
    )
    assert after["Endpoint"]["Address"] == live_addr, (
        f"the live instance's endpoint must be unchanged after a rejected restore; was "
        f"{live_addr!r}, now {after['Endpoint']['Address']!r}"
    )

    # --- Effect absent, observation 2, and the positive control: the live database still holds
    #     all four rows (so the snapshot's three-row image did NOT overwrite it), and it is still
    #     a working database that accepts and returns a new write.
    conn = _sql_connect_with_retry(live_addr_dial, live_port_dial, _DB)
    try:
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma"), (4, "post-snapshot")], (
            "a rejected restore must not overwrite the live database: all four rows must still "
            "be present, including row 4 which the snapshot cannot contain. Seeing exactly rows "
            f"1-3 would mean the snapshot was restored over the live instance. Got {rows!r}"
        )
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (5, 'still-writable')")
        written = [tuple(r) for r in _sql_rows(conn, f"SELECT val FROM {_TABLE} WHERE id = 5")]
        assert written == [("still-writable",)], (
            f"the live database must still accept writes after the rejected restore; got {written!r}"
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
