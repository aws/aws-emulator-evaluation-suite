"""read-replica-replication-query-and-promote."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-replication-query-and-promote"
GROUP = 'instance_lifecycle'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_dp_replica"
_READ_ONLY_SQLSTATE = "25006"
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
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


def _wait_instance_available(ctx, rds, inst_id, *, timeout_s=2100):
    """Poll a DB instance to 'available' and return its describe payload."""
    timeout_s = _budget_s(ctx, timeout_s)
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    if (inst is None or inst.get("DBInstanceStatus") != "available") and _budget_spent(ctx):
        raise TimeoutError(f"DB instance {inst_id} available: the run budget ended first; not graded")
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _issue_delete(rds, inst_id):
    """DeleteDBInstance with no final snapshot; an instance already gone or deleting is fine."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=inst_id,
            SkipFinalSnapshot=True,
            DeleteAutomatedBackups=True,
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code == "DBInstanceNotFound":
            return
        if code != "InvalidDBInstanceState":
            raise


def _delete_instances(rds, inst_ids, *, timeout_s=1500):
    """Delete the instances together and wait until every one is gone; raise naming any left."""
    errors = []
    for inst_id in inst_ids:
        try:
            _issue_delete(rds, inst_id)
        except ClientError as exc:
            errors.append(f"{inst_id}: {exc}")
    deadline = time.monotonic() + timeout_s
    left = list(inst_ids)
    while left and time.monotonic() < deadline:
        present = {i: _instance(rds, i) for i in left}
        left = [i for i, inst in present.items() if inst is not None]
        for i in left:
            # A delete refused mid-modification (e.g. a promotion) is issued again once it settles.
            if present[i].get("DBInstanceStatus") == "available":
                _issue_delete(rds, i)
        if left:
            time.sleep(2)
    if left:
        errors.append(f"still present {timeout_s}s after DeleteDBInstance: {left}")
    if errors:
        raise RuntimeError("; ".join(errors))


def _delete_when_released(delete, busy_codes, gone_codes, what, *, timeout_s=1200, interval_s=2):
    """Delete a resource, retrying while a deleting DB instance still holds it; raise on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise RuntimeError(f"{what} did not delete: {exc}") from exc
        time.sleep(interval_s)


def _network_db_subnet_group(ctx, rds):
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-behav-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
        ("DBSubnetGroupNotFoundFault",),
        f"DB subnet group {name}",
    ))
    return name


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting the runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",),
        ("InvalidGroup.NotFound",),
        f"security group {sg_id}",
    ))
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
    """Open a real postgres connection. A missing psycopg raises ImportError."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_connect_with_retry(ctx, host, port, dbname, *, budget_s=420):
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
    budget_s = _budget_s(ctx, budget_s)
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, dbname)
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(f"SQL connection to {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(1)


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


def _sql_error(conn, statement):
    """Execute a statement expected to fail; return the driver exception, or None."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
    except Exception as exc:  # noqa: BLE001 — the driver's own error type is what we inspect
        return exc
    finally:
        cur.close()
    return None


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A read replica is advertised on both sides, replicates committed rows and refuses writes with
    SQLSTATE 25006; PromoteReadReplica severs the link, keeps the replicated row and accepts writes.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ReadRepl.html
    """
    rds = ctx.client("rds")
    version = _default_engine_version(rds, "postgres")

    subnet_group = _network_db_subnet_group(ctx, rds)
    sg_id = _open_sg(ctx, 5432)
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
        "DBSubnetGroupName": subnet_group,
        "VpcSecurityGroupIds": [sg_id],
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
    }
    if version:
        create["EngineVersion"] = version
    rds.create_db_instance(**create)
    # The replica id is fixed up front so this one teardown (registered after the security group
    # and subnet group, so it runs before them) deletes the source and the replica together and
    # waits until both are gone.
    rep_id = ctx.unique_name("sim2real-behav-repl-")
    ctx.on_cleanup(lambda: _delete_instances(rds, [rep_id, src_id]))

    src = _wait_instance_available(ctx, rds, src_id)
    src_addr, src_port = src["Endpoint"]["Address"], src["Endpoint"]["Port"]
    src_addr_dial, src_port_dial = ctx.endpoint_host(src_addr, int(src_port))

    conn = _sql_connect_with_retry(ctx, src_addr_dial, src_port_dial, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'primary-write')")
        seeded = [tuple(r) for r in _sql_rows(conn, f"SELECT val FROM {_TABLE}")]
        assert seeded == [("primary-write",)], (
            f"the row just committed on the source must read back on the source itself; got {seeded!r}"
        )
        assert _sql_rows(conn, "SELECT pg_is_in_recovery()")[0][0] is False, (
            "the source instance must not be in recovery — it is the writer"
        )
    finally:
        conn.close()

    # --- Create the replica.
    rds.create_db_instance_read_replica(
        DBInstanceIdentifier=rep_id,
        SourceDBInstanceIdentifier=src_id,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
    )

    rep = _wait_instance_available(ctx, rds, rep_id)
    rep_addr, rep_port = rep["Endpoint"]["Address"], rep["Endpoint"]["Port"]
    rep_addr_dial, rep_port_dial = ctx.endpoint_host(rep_addr, int(rep_port))

    # --- (1) The topology is advertised on both sides.
    assert rep.get("ReadReplicaSourceDBInstanceIdentifier") == src_id, (
        "the replica must name its source in ReadReplicaSourceDBInstanceIdentifier; got "
        f"{rep.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    replicas = _poll(
        lambda: (_instance(rds, src_id) or {}).get("ReadReplicaDBInstanceIdentifiers") or [],
        lambda ids: rep_id in ids,
        timeout_s=_budget_s(ctx, 600),
        interval_s=2,
    )
    if rep_id not in replicas and _budget_spent(ctx):
        raise TimeoutError(f"{src_id} listing {rep_id}: the run budget ended first; not graded")
    assert rep_id in replicas, (
        f"the source must list {rep_id} in ReadReplicaDBInstanceIdentifiers; got {replicas!r} — "
        "the replication relationship is only recorded on one side"
    )
    assert rep_addr != src_addr, (
        "the replica must serve its own endpoint so readers can be pointed at it"
    )

    # --- (2) Replication actually moves data, and (3) the replica refuses writes.
    conn = _sql_connect_with_retry(ctx, rep_addr_dial, rep_port_dial, _DB)
    try:
        assert conn is not None, "connecting to the replica's own endpoint must yield a live connection"
        in_recovery = _sql_rows(conn, "SELECT pg_is_in_recovery()")[0][0]
        assert in_recovery is True, (
            "a read replica's engine must report pg_is_in_recovery() = true; it reports "
            f"{in_recovery!r}, so this is not a replicating standby"
        )
        rows = _poll(
            lambda: [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")],
            lambda r: r == [(1, "primary-write")],
            timeout_s=_budget_s(ctx, 600),
            interval_s=2,
        )
        if rows != [(1, "primary-write")] and _budget_spent(ctx):
            raise TimeoutError("the source row on the replica: the run budget ended first; not graded")
        assert rows == [(1, "primary-write")], (
            "the row committed on the source must replicate to the replica; the replica "
            f"returns {rows!r}"
        )

        # Over-permissiveness guard: a replica must not accept writes.
        exc = _sql_error(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'replica-write')")
        assert exc is not None, (
            "INSERT on a read replica was ACCEPTED; a replica is read-only and accepting "
            "writes silently diverges it from its source"
        )
        sqlstate = getattr(exc, "sqlstate", None)
        assert sqlstate == _READ_ONLY_SQLSTATE, (
            f"the replica must refuse the write with SQLSTATE {_READ_ONLY_SQLSTATE} "
            f"(read_only_sql_transaction); got {sqlstate!r} ({exc!r})"
        )
    finally:
        conn.close()

    # The rejected write must not have landed on either side.
    conn = _sql_connect_with_retry(ctx, src_addr_dial, src_port_dial, _DB)
    try:
        count = int(_sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")[0][0])
        assert count == 1, (
            f"the write rejected on the replica must not appear on the source; it holds "
            f"{count} rows"
        )
    finally:
        conn.close()

    # --- (4) Promotion severs replication and makes the instance writable.
    rds.promote_read_replica(DBInstanceIdentifier=rep_id, BackupRetentionPeriod=1)
    promoted = _poll(
        lambda: _instance(rds, rep_id),
        lambda i: i is not None
        and i.get("DBInstanceStatus") == "available"
        and not i.get("ReadReplicaSourceDBInstanceIdentifier"),
        timeout_s=_budget_s(ctx, 1800),
        interval_s=2,
    )
    promoted_ready = (
        promoted is not None
        and promoted.get("DBInstanceStatus") == "available"
        and not promoted.get("ReadReplicaSourceDBInstanceIdentifier")
    )
    if not promoted_ready and _budget_spent(ctx):
        raise TimeoutError(f"{rep_id} promoted and available: the run budget ended first; not graded")
    assert promoted is not None, f"the promoted instance {rep_id} disappeared"
    assert not promoted.get("ReadReplicaSourceDBInstanceIdentifier"), (
        "PromoteReadReplica must clear ReadReplicaSourceDBInstanceIdentifier; it is still "
        f"{promoted.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    promoted_address_dial, promoted_port_dial = ctx.endpoint_host(promoted["Endpoint"]["Address"], int(promoted["Endpoint"]["Port"]))
    src_after = _poll(
        lambda: (_instance(rds, src_id) or {}).get("ReadReplicaDBInstanceIdentifiers") or [],
        lambda ids: rep_id not in ids,
        timeout_s=_budget_s(ctx, 600),
        interval_s=2,
    )
    if rep_id in src_after and _budget_spent(ctx):
        raise TimeoutError(f"{src_id} dropping {rep_id}: the run budget ended first; not graded")
    assert rep_id not in src_after, (
        f"the source must stop listing the promoted instance; it still reports {src_after!r}"
    )

    conn = _sql_connect_with_retry(ctx, promoted_address_dial, promoted_port_dial, _DB)
    try:
        in_recovery = _poll(
            lambda: _sql_rows(conn, "SELECT pg_is_in_recovery()")[0][0],
            lambda v: v is False,
            timeout_s=_budget_s(ctx, 600),
            interval_s=2,
        )
        if in_recovery is not False and _budget_spent(ctx):
            raise TimeoutError(f"{rep_id} leaving recovery: the run budget ended first; not graded")
        assert in_recovery is False, (
            "a promoted replica's engine must leave recovery; pg_is_in_recovery() is still "
            f"{in_recovery!r}"
        )
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "primary-write")], (
            f"promotion must preserve the replicated data; got {rows!r}"
        )
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (3, 'post-promote-write')")
        rows = [tuple(r) for r in _sql_rows(conn, f"SELECT val FROM {_TABLE} WHERE id = 3")]
        assert rows == [("post-promote-write",)], (
            f"the promoted instance must accept writes; got {rows!r}"
        )
    finally:
        conn.close()

    # The former source must be unaffected by the promoted instance's write.
    conn = _sql_connect_with_retry(ctx, src_addr_dial, src_port_dial, _DB)
    try:
        count = int(_sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")[0][0])
        assert count == 1, (
            "after promotion the two databases are independent, so the source must NOT see the "
            f"promoted instance's write; the source holds {count} rows"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
