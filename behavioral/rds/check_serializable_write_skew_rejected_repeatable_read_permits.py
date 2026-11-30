"""serializable-write-skew-rejected-repeatable-read-permits."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serializable-write-skew-rejected-repeatable-read-permits"
GROUP = 'transactions'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_write_skew"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "serializable-write-skew"},
]
#: A db.t4g.micro postgres instance typically reaches 'available' in about 5 minutes.
_AVAILABLE_TIMEOUT_S = 1500.0
#: Bound on the inline teardown wait for the instance to be deleted.
_DELETE_TIMEOUT_S = 1500.0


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


def _wait_instance_available(rds, inst_id, *, timeout_s=_AVAILABLE_TIMEOUT_S):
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


def _delete_instance_and_wait(rds, inst_id, *, timeout_s=_DELETE_TIMEOUT_S):
    """Delete a DB instance and poll until DescribeDBInstances says it is gone; returns whether it
    went within timeout_s. InvalidDBInstanceState is retried, every other error raised."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceNotFound":
                return True
            if code != "InvalidDBInstanceState":
                raise
            if (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"):
                break
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)
    gone = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                 timeout_s=max(60.0, deadline - time.monotonic()), interval_s=2)
    return gone is None


def _delete_sg_and_wait(ec2, sg_id, *, timeout_s=600.0):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance still
    holds its ENI; returns whether it went within timeout_s, every other error raised."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return True
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return True
            if code != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)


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
    ctx.on_cleanup(lambda: _delete_sg_and_wait(ec2, sg_id, timeout_s=50.0))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return ec2, sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=engine, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}")


def _pg_connect(host, port, *, autocommit=True, isolation_level=None):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg

    conn = psycopg.connect(host=host, port=int(port), user=_USER, password=_PASS, dbname=_DB,
                            connect_timeout=30,
                            cursor_factory=psycopg.ClientCursor)
    if isolation_level is not None:
        conn.isolation_level = psycopg.IsolationLevel[isolation_level.replace(" ", "_")]
    conn.autocommit = autocommit
    return conn


def _pg_connect_with_retry(host, port, *, budget_s=420.0, **kw):
    """_pg_connect with retry: a just-available endpoint refuses connections briefly. A connection
    that never succeeds is an AssertionError, never a skip."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, **kw)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
                    f"{budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _close_all(*conns):
    for conn in conns:
        if conn is None:
            continue
        try:
            conn.close()
        except Exception:  # noqa: BLE001 — best-effort session teardown
            pass


def _seed(setup):
    """(Re)create the canonical write-skew fixture and assert it reads back."""
    _rows(setup, f"DROP TABLE IF EXISTS {_TABLE}")
    _rows(setup, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, colour TEXT NOT NULL)")
    _rows(setup, f"INSERT INTO {_TABLE} (id, colour) VALUES (1, 'black'), (2, 'white')")
    seeded = _rows(setup, f"SELECT id, colour FROM {_TABLE} ORDER BY id")
    assert seeded == [(1, "black"), (2, "white")], (
        f"the write-skew fixture must start as [(1,'black'),(2,'white')]; got {seeded!r}"
    )


def _interleave(addr, port, level):
    """Run the canonical write-skew interleaving at *level* on two fresh sessions.

    Returns (isolation_reported, a_count, b_count, refusals) where refusals is the list of
    (session-name, psycopg.Error) for the commits the engine REFUSED. The statement sequence is
    byte-identical between the two levels; only ``isolation_level`` differs, which is what makes
    the pair a differential rather than two unrelated observations.
    """
    import psycopg

    a = b = None
    try:
        a = _pg_connect_with_retry(addr, port, budget_s=180.0, autocommit=False,
                                   isolation_level=level)
        b = _pg_connect_with_retry(addr, port, budget_s=180.0, autocommit=False,
                                   isolation_level=level)
        reported = (_rows(a, "SHOW transaction_isolation"),
                    _rows(b, "SHOW transaction_isolation"))
        a_count = _rows(a, f"SELECT count(*) FROM {_TABLE} WHERE colour = 'black'")
        b_count = _rows(b, f"SELECT count(*) FROM {_TABLE} WHERE colour = 'white'")
        _rows(a, f"UPDATE {_TABLE} SET colour = 'white' WHERE colour = 'black'")
        _rows(b, f"UPDATE {_TABLE} SET colour = 'black' WHERE colour = 'white'")
        refusals = []
        for name, conn in (("a", a), ("b", b)):
            try:
                conn.commit()
            except psycopg.Error as exc:
                refusals.append((name, exc))
        return reported, a_count, b_count, refusals
    finally:
        _close_all(b, a)
# ===== end helpers =====


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """The same two-session write-skew interleaving on one PostgreSQL instance commits both sides under
    REPEATABLE READ, while under SERIALIZABLE exactly one commit is refused with SQLSTATE 40001 and
    its write is absent afterwards."""
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)
    klass = _orderable_class(rds, engine, version)

    ec2, sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_USER,
        MasterUserPassword=_PASS, DBName=_DB, BackupRetentionPeriod=0,
        PubliclyAccessible=False, VpcSecurityGroupIds=[sg_id], DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    # Failure-path net only; the verified teardown is inline in the finally below.
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, inst_id, timeout_s=50.0))

    body_ok = False
    try:
        inst = _wait_instance_available(rds, inst_id)
        addr = inst["Endpoint"]["Address"]
        port = inst["Endpoint"]["Port"]
        addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

        setup = _pg_connect_with_retry(addr_dial, port_dial)
        witness = None
        try:
            # The per-session level below must come from the CLIENT, not from an instance-wide
            # default -- otherwise arm A is not really running at a different level from arm B.
            server_default = _rows(setup, "SELECT current_setting('default_transaction_isolation')")
            assert server_default == [("read committed",)], (
                "RDS PostgreSQL's instance-wide default_transaction_isolation must be "
                "'read committed', so both arms below get their level from the client and not "
                f"from the server; the engine reports {server_default!r}"
            )

            # ---------- arm A: REPEATABLE READ permits the anomaly ----------
            _seed(setup)
            reported, a_count, b_count, refusals = _interleave(addr_dial, port_dial, "REPEATABLE READ")
            assert reported == ([("repeatable read",)], [("repeatable read",)]), (
                "both arm-A sessions must really be running at REPEATABLE READ; the engine "
                f"reports {reported!r}"
            )
            assert a_count == [(1,)] and b_count == [(1,)], (
                "each arm-A session must see exactly one row of the other's colour before either "
                f"writes, or no write skew is set up at all; got {a_count!r} and {b_count!r}"
            )
            assert refusals == [], (
                "under REPEATABLE READ PostgreSQL PERMITS write skew: both commits must succeed. "
                f"The engine refused {[(n, e.sqlstate, str(e)[:120]) for n, e in refusals]!r}"
            )
            witness = _pg_connect_with_retry(addr_dial, port_dial, budget_s=120.0)
            skewed = _rows(witness, f"SELECT id, colour FROM {_TABLE} ORDER BY id")
            assert skewed == [(1, "white"), (2, "black")], (
                "the write skew must actually have HAPPENED under REPEATABLE READ -- both rows "
                "swapped colour, which no serial execution of the two transactions could produce. "
                f"Without this the arm-B refusal below would prove nothing about the isolation "
                f"level. An independent session reads {skewed!r}"
            )

            # ---------- arm B: SERIALIZABLE refuses one of them ----------
            _seed(setup)
            reported, a_count, b_count, refusals = _interleave(addr_dial, port_dial, "SERIALIZABLE")
            assert reported == ([("serializable",)], [("serializable",)]), (
                "both arm-B sessions must really be running at SERIALIZABLE, or the 40001 below "
                f"is an accident; the engine reports {reported!r}"
            )
            assert a_count == [(1,)] and b_count == [(1,)], (
                "arm B must set up the identical interleaving as arm A; the two sessions saw "
                f"{a_count!r} and {b_count!r}"
            )
            assert len(refusals) == 1, (
                "under SERIALIZABLE exactly one of the two commits must be refused -- the "
                "identical statement sequence that both-committed under REPEATABLE READ. "
                f"{len(refusals)} were refused "
                f"({[(n, e.sqlstate) for n, e in refusals]!r})"
            )
            victim_name, victim_exc = refusals[0]
            assert victim_exc.sqlstate == "40001", (
                "the cancelled transaction must be refused with SQLSTATE 40001 "
                f"(serialization_failure); the engine raised {victim_exc.sqlstate!r}: "
                f"{str(victim_exc)[:200]!r}"
            )
            assert victim_exc.diag.sqlstate == "40001", (
                "the ErrorResponse diagnostic record must carry the same SQLSTATE as the exception "
                "(it is a wire field, not a client-side invention); diag reports "
                f"{victim_exc.diag.sqlstate!r}"
            )
            assert victim_exc.diag.severity == "ERROR", (
                f"the refusal must arrive at severity ERROR; diag reports "
                f"{victim_exc.diag.severity!r}"
            )

            # Effect-absent: the cancelled transaction's UPDATE left no trace. The expected state
            # is DERIVED from which side survived, never from which side we hoped would lose.
            survivor_colour = "black" if victim_name == "a" else "white"
            expected = [(1, survivor_colour), (2, survivor_colour)]
            final = _rows(witness, f"SELECT id, colour FROM {_TABLE} ORDER BY id")
            assert final == expected, (
                f"session {victim_name!r} was refused with 40001, so ONLY the surviving "
                f"transaction's write may be visible: an independent session must read "
                f"{expected!r} and reads {final!r}"
            )
            count = _rows(witness, f"SELECT count(*) FROM {_TABLE}")
            assert count == [(2,)], (
                f"the rolled-back transaction must not have added a row; count(*) is {count!r}"
            )

            # ---------- control: the refusal was a verdict, not a broken statement ----------
            retry = _pg_connect_with_retry(addr_dial, port_dial, budget_s=120.0, autocommit=False,
                                           isolation_level="SERIALIZABLE")
            try:
                victim_colour = "white" if victim_name == "a" else "black"
                other = "black" if victim_name == "a" else "white"
                _rows(retry, f"SELECT count(*) FROM {_TABLE} WHERE colour = '{other}'")
                _rows(retry, f"UPDATE {_TABLE} SET colour = '{victim_colour}' "
                             f"WHERE colour = '{other}'")
                retry.commit()
            finally:
                _close_all(retry)
            retried = _rows(witness, f"SELECT DISTINCT colour FROM {_TABLE}")
            assert retried == [(victim_colour,)], (
                "re-running the refused transaction with no concurrent conflict must SUCCEED, "
                "proving the 40001 was a conflict verdict rather than a permanently broken "
                f"statement; an independent session reads distinct colours {retried!r} instead of "
                f"[({victim_colour!r},)]"
            )
        finally:
            _close_all(witness, setup)
        body_ok = True
    finally:
        inst_gone = _delete_instance_and_wait(rds, inst_id)
        sg_gone = _delete_sg_and_wait(ec2, sg_id)
        if body_ok:
            assert inst_gone is True, (
                f"DB instance {inst_id} was not confirmed deleted within {_DELETE_TIMEOUT_S}s"
            )
            assert sg_gone is True, (
                f"security group {sg_id} was not confirmed deleted after the instance"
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
