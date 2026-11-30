"""replica-session-read-only-override-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-session-read-only-override-rejected"
GROUP = 'overly-permissive'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_replica_readonly"
_READ_ONLY_SQLSTATE = "25006"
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


def _delete_instance(rds, inst_id):
    """Issue the delete with no final snapshot and return without waiting; the subnet group and
    security group teardowns wait for the instance to release them."""
    _delete_when_released(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A security group in this region's VPC admitting only the in-VPC runner on *port*, tagged at creation."""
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
    """Open a real postgres connection. A missing psycopg raises ImportError."""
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


def _sqlstate(conn, statement):
    """Run a statement that MUST fail and return the engine's own SQLSTATE.

    Raises rather than returning a falsy sentinel when the statement is ACCEPTED: an accepted
    write is the strongest signal this check can produce, and returning "" for it would read as
    an error-code mismatch instead of the over-permissiveness it is.
    """
    cur = conn.cursor()
    try:
        cur.execute(statement)
    except Exception as exc:  # noqa: BLE001 — the driver's own error type is what we inspect
        conn.rollback()
        return getattr(exc, "sqlstate", None), exc
    finally:
        cur.close()
    raise AssertionError(
        f"the engine ACCEPTED a statement that must be refused: {statement!r}"
    )


def _count(conn, table):
    """The row count currently visible in *table* on this connection."""
    return int(_sql_rows(conn, f"SELECT count(*) FROM {table}")[0][0])


def _show(conn, setting):
    """The session's current value of a postgres setting."""
    return _sql_rows(conn, f"SHOW {setting}")[0][0]
# ===== end helpers =====


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Turning default_transaction_read_only off on a read replica is accepted, yet the replica still
    reports transaction_read_only = on and refuses the write with SQLSTATE 25006, while the same
    setting governs writes on the source: replica read-only-ness follows its recovery state."""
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
        # A read replica requires automated backups on the source.
        "BackupRetentionPeriod": 1,
        "PubliclyAccessible": False,
        "VpcSecurityGroupIds": [sg_id],
        "DeletionProtection": False,
        "Tags": _MANAGED_TAGS,
        "DBSubnetGroupName": subnet_group,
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
        assert _count(writer, _TABLE) == 1, (
            "the seed row must be committed on the source before the replica exists; the source "
            f"holds {_count(writer, _TABLE)} rows"
        )

        rep_id = ctx.unique_name("sim2real-behav-repl-")
        rds.create_db_instance_read_replica(
            DBInstanceIdentifier=rep_id,
            SourceDBInstanceIdentifier=src_id,
            DBInstanceClass="db.t3.micro",
            PubliclyAccessible=False,
            VpcSecurityGroupIds=[sg_id],
            DeletionProtection=False,
            Tags=_MANAGED_TAGS,
        )
        # Registered SECOND -> torn down FIRST, before its source.
        ctx.on_cleanup(lambda: _delete_instance(rds, rep_id))

        rep = _wait_instance_available(rds, rep_id)
        rep_addr, rep_port = rep["Endpoint"]["Address"], rep["Endpoint"]["Port"]
        rep_addr_dial, rep_port_dial = ctx.endpoint_host(rep_addr, int(rep_port))

        reader = _sql_connect_with_retry(rep_addr_dial, rep_port_dial, _DB)
        try:
            in_recovery = _sql_rows(reader, "SELECT pg_is_in_recovery()")[0][0]
            assert in_recovery is True, (
                "a read replica's engine must report pg_is_in_recovery() = true; it reports "
                f"{in_recovery!r}, so this is not a replicating standby"
            )

            # --- (1) The topology is live: the committed seed row is readable on the replica.
            seen = _poll(lambda: _count(reader, _TABLE), lambda n: n == 1, timeout_s=600)
            assert seen == 1, (
                f"the committed seed row must be readable on the replica; it holds {seen} rows"
            )

            # --- (2) The override attempt is ACCEPTED as a session setting.
            _sql_rows(reader, "SET default_transaction_read_only = off")
            knob = _show(reader, "default_transaction_read_only")
            assert knob == "off", (
                "SET default_transaction_read_only = off must be accepted on a replica — the "
                "claim is that it changes nothing, not that it is refused; the replica reports "
                f"{knob!r}"
            )

            # --- (3) And it changes nothing: the transaction is still read-only.
            forced = _show(reader, "transaction_read_only")
            assert forced == "on", (
                "a standby must force transaction_read_only = on regardless of "
                f"default_transaction_read_only; the replica reports {forced!r}, so its "
                "read-only state is a session flag a client can clear rather than a property of "
                "recovery"
            )

            # --- (4) The write is refused by the ENGINE, with its own SQLSTATE.
            state, exc = _sqlstate(
                reader, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'replica-override-write')"
            )
            assert state == _READ_ONLY_SQLSTATE, (
                f"the replica must refuse the write with SQLSTATE {_READ_ONLY_SQLSTATE} "
                f"(read_only_sql_transaction); got {state!r} ({exc!r})"
            )

            # --- (5) The effect is absent on both sides.
            on_replica = _count(reader, _TABLE)
            assert on_replica == 1, (
                f"the refused write must not be visible on the replica; it holds {on_replica} rows"
            )
            on_source = _count(writer, _TABLE)
            assert on_source == 1, (
                f"the refused write must not have reached the source either; it holds "
                f"{on_source} rows"
            )

            # --- (6) Positive control A: on the SOURCE the same knob does govern writes.
            _sql_rows(writer, "SET default_transaction_read_only = on")
            state, exc = _sqlstate(
                writer, f"INSERT INTO {_TABLE} (id, val) VALUES (3, 'source-readonly-write')"
            )
            assert state == _READ_ONLY_SQLSTATE, (
                f"with default_transaction_read_only = on the SOURCE must also refuse the write "
                f"with SQLSTATE {_READ_ONLY_SQLSTATE}; got {state!r} ({exc!r}) — the knob is "
                "inert here, so assertion (3) proves nothing about the replica"
            )
            assert _count(writer, _TABLE) == 1, (
                "the source's own refused write must not land either; it holds "
                f"{_count(writer, _TABLE)} rows"
            )

            # --- (7) Positive control B: with the knob off, the identical INSERT succeeds and
            #         replicates — so (4) was the replica's read-only state, not a dead pipe.
            _sql_rows(writer, "SET default_transaction_read_only = off")
            _sql_rows(writer, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'source-write')")
            landed = [tuple(r) for r in _sql_rows(writer, f"SELECT id, val FROM {_TABLE} WHERE id = 4")]
            assert landed == [(4, "source-write")], (
                f"the source must accept the write once its knob is off; it returns {landed!r}"
            )
            replicated = _poll(
                lambda: [tuple(r) for r in _sql_rows(reader, f"SELECT id, val FROM {_TABLE} WHERE id = 4")],
                lambda r: r == [(4, "source-write")],
                timeout_s=600,
            )
            assert replicated == [(4, "source-write")], (
                "the source's accepted write must replicate to the replica; the replica returns "
                f"{replicated!r}"
            )
            assert _count(reader, _TABLE) == 2, (
                "the replica must hold exactly the two rows the source committed — the seed and "
                f"the accepted write, and neither refused one; it holds {_count(reader, _TABLE)}"
            )
        finally:
            reader.close()
    finally:
        writer.close()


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=600.0, interval_s=2.0,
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
