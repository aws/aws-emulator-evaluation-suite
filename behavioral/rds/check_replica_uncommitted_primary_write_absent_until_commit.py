"""replica-uncommitted-primary-write-absent-until-commit."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-uncommitted-primary-write-absent-until-commit"
GROUP = 'transactions'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_replica_commit"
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


def _wait_instance_available(rds, inst_id, *, timeout_s=1200):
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


def _delete_instance(rds, inst_id):
    """Issue the delete with no final snapshot and return without waiting; the subnet group and
    security group teardowns wait for the instance to release them."""
    _delete_until_accepted(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "InvalidDBInstanceState", "DBInstanceNotFound", timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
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


def _sql_connect(host, port, dbname, *, autocommit=True):
    """Open a real postgres connection. A missing psycopg raises ImportError."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = autocommit
    return conn


def _sql_connect_with_retry(host, port, dbname, *, autocommit=True, budget_s=420):
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, dbname, autocommit=autocommit)
        except AssertionError:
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


def _ids(conn, table):
    """The set of ids currently visible in *table* on this connection."""
    return {int(r[0]) for r in _sql_rows(conn, f"SELECT id FROM {table}")}
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A read replica exposes only the source's committed state: an in-flight transaction's rows are
    absent on the replica until it commits, and a rolled-back transaction's rows never appear."""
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
        # A read replica requires automated backups on the source.
        "BackupRetentionPeriod": 1,
        "PubliclyAccessible": False,
        "VpcSecurityGroupIds": [sg_id],
        "DBSubnetGroupName": subnet_group,
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
    }
    if version:
        create["EngineVersion"] = version
    rds.create_db_instance(**create)
    # Registered FIRST -> torn down LAST (LIFO), i.e. after the replica.
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))

    src = _wait_instance_available(rds, src_id)
    src_addr, src_port = src["Endpoint"]["Address"], src["Endpoint"]["Port"]
    src_addr_dial, src_port_dial = ctx.endpoint_host(src_addr, int(src_port))

    writer = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB)
    try:
        _sql_rows(writer, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(writer, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'committed-seed')")
        seeded = [tuple(r) for r in _sql_rows(writer, f"SELECT id, val FROM {_TABLE}")]
        assert seeded == [(1, "committed-seed")], (
            f"the seed row must be committed on the source before the replica exists; got {seeded!r}"
        )

        rep_id = ctx.unique_name("sim2real-behav-repl-")
        rds.create_db_instance_read_replica(
            DBInstanceIdentifier=rep_id,
            SourceDBInstanceIdentifier=src_id,
            DBInstanceClass="db.t3.micro",
            PubliclyAccessible=False,
            VpcSecurityGroupIds=[sg_id],
            DBSubnetGroupName=subnet_group,
            DeletionProtection=False,
            Tags=_MANAGED_TAGS,
        )
        # Registered SECOND -> torn down FIRST, before its source.
        ctx.on_cleanup(lambda: _delete_instance(rds, rep_id))

        rep = _wait_instance_available(rds, rep_id)
        rep_addr, rep_port = rep["Endpoint"]["Address"], rep["Endpoint"]["Port"]
        assert rep_addr != src_addr, (
            "the replica must serve its own endpoint so a reader can be pointed at it; it "
            f"advertises {rep_addr!r}, the same host as the source"
        )
        rep_addr_dial, rep_port_dial = ctx.endpoint_host(rep_addr, int(rep_port))

        reader = _sql_connect_with_retry(rep_addr_dial, rep_port_dial, _DB)
        try:
            # --- (1) The replica is a standby and the committed seed reaches it.
            in_recovery = _sql_rows(reader, "SELECT pg_is_in_recovery()")[0][0]
            assert in_recovery is True, (
                "a read replica's engine must report pg_is_in_recovery() = true; it reports "
                f"{in_recovery!r}, so this is not a replicating standby"
            )
            visible = _poll(lambda: _ids(reader, _TABLE), lambda s: s == {1}, timeout_s=600)
            assert visible == {1}, (
                f"the committed seed row must replicate to the replica; it sees ids {visible!r}"
            )

            # --- An in-flight transaction on the source, deliberately left uncommitted.
            pending = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB, autocommit=False)
            try:
                cur = pending.cursor()
                cur.execute(f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'uncommitted-write')")
                cur.close()

                # The liveness marker: committed AFTER row 2 was written, from another session.
                # Its arrival on the replica proves WAL past row 2's insert has been applied, so
                # the absence asserted next is an invariant and not a race with replication lag.
                _sql_rows(writer, f"INSERT INTO {_TABLE} (id, val) VALUES (3, 'marker-commit')")
                marked = _poll(lambda: _ids(reader, _TABLE), lambda s: 3 in s, timeout_s=600)
                assert 3 in marked, (
                    "the marker row committed on the source must reach the replica; the replica "
                    f"sees ids {marked!r}, so replication is not live and the absence below would "
                    "prove nothing"
                )

                # --- (2) The uncommitted row is NOT on the replica.
                assert marked == {1, 3}, (
                    "the replica must expose committed state only: with the marker row 3 already "
                    f"applied, the uncommitted row 2 must still be absent, but the replica sees "
                    f"ids {marked!r}"
                )

                # --- (3) Nor is it visible to a concurrent reader on the source itself.
                on_source = _ids(writer, _TABLE)
                assert on_source == {1, 3}, (
                    "an uncommitted row must not be visible to another session on the source "
                    f"either; that session sees ids {on_source!r}"
                )

                pending.commit()
            finally:
                pending.close()

            # --- (4) The effect returns once the transaction commits.
            committed = _poll(lambda: _ids(reader, _TABLE), lambda s: 2 in s, timeout_s=600)
            assert committed == {1, 2, 3}, (
                "after COMMIT the previously-invisible row must replicate to the replica; it "
                f"sees ids {committed!r}"
            )
            row2 = [tuple(r) for r in _sql_rows(reader, f"SELECT id, val FROM {_TABLE} WHERE id = 2")]
            assert row2 == [(2, "uncommitted-write")], (
                f"the committed row must arrive with its own value; the replica returns {row2!r}"
            )

            # --- A transaction that rolls back, against a second liveness marker.
            aborted = _sql_connect_with_retry(src_addr_dial, src_port_dial, _DB, autocommit=False)
            try:
                cur = aborted.cursor()
                cur.execute(f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'rolled-back-write')")
                cur.close()
                aborted.rollback()
            finally:
                aborted.close()

            _sql_rows(writer, f"INSERT INTO {_TABLE} (id, val) VALUES (5, 'marker-after-rollback')")
            final = _poll(lambda: _ids(reader, _TABLE), lambda s: 5 in s, timeout_s=600)
            assert 5 in final, (
                "the second marker row must reach the replica; the replica sees ids "
                f"{final!r}, so the absence below would prove nothing"
            )

            # --- (5) The rolled-back row is absent on the replica, permanently.
            assert final == {1, 2, 3, 5}, (
                "a rolled-back row must never appear on the replica: with marker row 5 already "
                f"applied, row 4 must be absent, but the replica sees ids {final!r}"
            )
        finally:
            reader.close()

        # --- (6) And absent on the source, so nothing above merely lagged.
        on_source = _ids(writer, _TABLE)
        assert on_source == {1, 2, 3, 5}, (
            f"the rolled-back row must not exist on the source either; it sees ids {on_source!r}"
        )
    finally:
        writer.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
