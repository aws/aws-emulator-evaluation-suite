"""deep-rds-1-rds-engine-truth-aurora-postgres-constraint-and-lock-violations-rejected."""

from __future__ import annotations

import concurrent.futures
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-rds-1-rds-engine-truth-aurora-postgres-constraint-and-lock-violations-rejected"
GROUP = "engine-truth"
SERVICES = ["rds"]

_DB = "enginetruth"
_ADMIN = "sim2real"
_PORT = 5432
_ENGINE = "aurora-postgresql"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deep-rds-1-rds-engine-truth-apg"},
]


def _poll_until(probe, pred, *, timeout_s, interval_s, description, ctx=None):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


_BUSY_CODES = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBClusterStateFault",
    "InvalidDBSubnetGroupStateFault", "InvalidDBParameterGroupState", "OperationAbortedException",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete; the tolerated not-found codes count as deleted, a refusal while a dependency is
    still being released is retried to the deadline, and every other error raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted: {code!r}") from exc
        time.sleep(interval_s)


def _password():
    """A fresh random admin password per run, so it is never a constant. Letters and digits
    only: RDS rejects / @ " and space."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(29))


def _network(ctx):
    """A security group admitting only the in-VPC runner on the DB port and a DB subnet group over
    the run's shared network's private subnets; the check never modifies the network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS engine-truth data plane", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name, DBSubnetGroupDescription="sim2real engine-truth subnets",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {group_name}"))
    return group_name, sg_id


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id),
                  "DBInstanceNotFound", what=f"db instance {inst_id}")
    try:
        _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500,
                    interval_s=2, description=f"db instance {inst_id} disappearing")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _delete_cluster(rds, cluster_id):
    # DeleteDBCluster is refused (InvalidDBClusterStateFault) while a member instance exists, so
    # the retry is what lets this converge once the member registered after it is gone.
    _retry_delete(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault", timeout_s=1500, what=f"db cluster {cluster_id}")
    try:
        _poll_until(lambda: _cluster(rds, cluster_id), lambda c: c is None, timeout_s=1200,
                    interval_s=2, description=f"db cluster {cluster_id} disappearing")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=engine, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.medium", "db.t3.medium", "db.r6g.large", "db.r5.large"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable class for {engine} {version}: {sorted(classes)!r}")


def _pg_connect(host, port, password, *, autocommit, application_name="sim2real"):
    import psycopg

    conn = psycopg.connect(host=host, port=int(port), user=_ADMIN, password=password,
                            dbname=_DB, sslmode="require", connect_timeout=30,
                            application_name=application_name,
                            cursor_factory=psycopg.ClientCursor)
    conn.autocommit = autocommit
    return conn


def _rows(conn, statement, params=None):
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _refusal(conn, statement, params=None):
    """Run a statement that MUST be refused -> (sqlstate, constraint_name); raises if the engine
    accepts it, so an accepted write cannot read like a mere SQLSTATE mismatch."""
    import psycopg

    cur = conn.cursor()
    try:
        cur.execute(statement, params)
    except psycopg.Error as exc:
        return exc.sqlstate, getattr(exc.diag, "constraint_name", None)
    finally:
        cur.close()
    raise AssertionError(f"the engine ACCEPTED a statement it must refuse: {statement!r} {params!r}")


def _attempt(conn, statement, params=None):
    """-> ('ok', None) or ('err', sqlstate). Used where WHICH session fails is the subject."""
    import psycopg

    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        return ("ok", None)
    except psycopg.Error as exc:
        return ("err", exc.sqlstate)
    finally:
        cur.close()

def _unique_beat(conn):
    _rows(conn, "CREATE TABLE s2r_users (id serial PRIMARY KEY, email text NOT NULL, "
                "CONSTRAINT s2r_users_email_uq UNIQUE (email))")
    # positive control: two distinct keys are both admitted
    _rows(conn, "INSERT INTO s2r_users (email) VALUES (%s)", ("ada@example.com",))
    _rows(conn, "INSERT INTO s2r_users (email) VALUES (%s)", ("bob@example.com",))
    assert _rows(conn, "SELECT count(*) FROM s2r_users") == [(2,)], "control inserts must land"
    # negative: the colliding key
    refused = _refusal(conn, "INSERT INTO s2r_users (email) VALUES (%s)", ("ada@example.com",))
    assert refused == ("23505", "s2r_users_email_uq"), (
        f"a duplicate key on a UNIQUE constraint must be refused with SQLSTATE 23505 naming "
        f"s2r_users_email_uq; got (sqlstate, constraint) {refused!r}")
    # effect absent
    left = _rows(conn, "SELECT email, count(*) FROM s2r_users GROUP BY email ORDER BY email")
    assert left == [("ada@example.com", 1), ("bob@example.com", 1)], (
        f"the refused duplicate must leave exactly one row per key; table holds {left!r}")


def _fk_beat(conn):
    _rows(conn, "CREATE TABLE s2r_parent (id int PRIMARY KEY)")
    _rows(conn, "CREATE TABLE s2r_child (id int PRIMARY KEY, parent_id int NOT NULL, "
                "CONSTRAINT s2r_child_parent_fk FOREIGN KEY (parent_id) "
                "REFERENCES s2r_parent (id) ON DELETE CASCADE)")
    _rows(conn, "INSERT INTO s2r_parent (id) VALUES (1), (2)")
    # positive control: children naming existing parents are admitted
    _rows(conn, "INSERT INTO s2r_child (id, parent_id) VALUES (10, 1), (11, 1), (20, 2)")
    assert _rows(conn, "SELECT count(*) FROM s2r_child") == [(3,)], "control child rows must land"
    # negative: a child naming no parent
    refused = _refusal(conn, "INSERT INTO s2r_child (id, parent_id) VALUES (99, 777)")
    assert refused == ("23503", "s2r_child_parent_fk"), (
        f"a child row naming a nonexistent parent must be refused with SQLSTATE 23503 naming "
        f"s2r_child_parent_fk; got (sqlstate, constraint) {refused!r}")
    assert _rows(conn, "SELECT count(*) FROM s2r_child WHERE id = 99") == [(0,)], (
        "the refused orphan must not have been written")
    # ON DELETE CASCADE removes the dependents of the deleted parent — and only those
    cur = conn.cursor()
    cur.execute("DELETE FROM s2r_parent WHERE id = 1")
    deleted = cur.rowcount
    cur.close()
    assert deleted == 1, f"deleting parent 1 must report one row deleted; got {deleted!r}"
    survivors = _rows(conn, "SELECT id, parent_id FROM s2r_child ORDER BY id")
    assert survivors == [(20, 2)], (
        f"ON DELETE CASCADE must remove parent 1's children (10, 11) and keep parent 2's (20); "
        f"s2r_child now holds {survivors!r}")


def _nowait_beat(open_conn):
    setup = open_conn(True, "s2r-nowait-setup")
    holder = open_conn(False, "s2r-nowait-holder")
    contender = open_conn(False, "s2r-nowait-contender")
    try:
        _rows(setup, "CREATE TABLE s2r_seats (id int PRIMARY KEY, taken_by text)")
        _rows(setup, "INSERT INTO s2r_seats (id, taken_by) VALUES (1, NULL), (2, NULL)")
        held = _rows(holder, "SELECT id FROM s2r_seats WHERE id = 1 FOR UPDATE")
        assert held == [(1,)], f"the holder must lock seat 1; got {held!r}"
        # positive control: an UNHELD row is locked immediately under NOWAIT
        free = _rows(contender, "SELECT id FROM s2r_seats WHERE id = 2 FOR UPDATE NOWAIT")
        assert free == [(2,)], f"NOWAIT on the unheld seat 2 must succeed; got {free!r}"
        # negative: the held row is refused immediately, not waited on
        started = time.monotonic()
        refused = _refusal(contender, "SELECT id FROM s2r_seats WHERE id = 1 FOR UPDATE NOWAIT")
        waited = time.monotonic() - started
        assert refused[0] == "55P03", (
            f"FOR UPDATE NOWAIT on a row another transaction holds must be refused with SQLSTATE "
            f"55P03 lock_not_available; got {refused[0]!r}")
        # elapsed-bound: NOWAIT is defined to refuse at once, never to queue on the lock.
        assert waited < 20, f"NOWAIT must not wait on the lock; it took {waited:.1f}s"
        contender.rollback()
        # the refusal leaves the holder's lock (and transaction) intact
        _rows(holder, "UPDATE s2r_seats SET taken_by = 'holder' WHERE id = 1")
        holder.commit()
        # restore: once the holder commits, the same NOWAIT lock is granted
        regained = _rows(contender, "SELECT id, taken_by FROM s2r_seats WHERE id = 1 "
                                    "FOR UPDATE NOWAIT")
        assert regained == [(1, "holder")], (
            f"after the holder commits, NOWAIT on seat 1 must succeed and see its write; "
            f"got {regained!r}")
        contender.commit()
    finally:
        for c in (contender, holder, setup):
            c.close()


def _deadlock_beat(open_conn):
    monitor = open_conn(True, "s2r-deadlock-monitor")
    a = open_conn(False, "s2r-deadlock-a")
    b = open_conn(False, "s2r-deadlock-b")
    try:
        _rows(monitor, "CREATE TABLE s2r_ledger (id int PRIMARY KEY, owner text NOT NULL)")
        _rows(monitor, "INSERT INTO s2r_ledger (id, owner) VALUES (1, 'init'), (2, 'init')")
        # a bound on every wait so a deadlock the engine never detects surfaces as a different
        # SQLSTATE (57014) instead of hanging the check
        for c in (a, b):
            _rows(c, "SET statement_timeout = '90s'")
        a_pid = _rows(a, "SELECT pg_backend_pid()")[0][0]
        _rows(a, "UPDATE s2r_ledger SET owner = 'A' WHERE id = 1")
        _rows(b, "UPDATE s2r_ledger SET owner = 'B' WHERE id = 2")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(_attempt, a, "UPDATE s2r_ledger SET owner = 'A' WHERE id = 2")
            _poll_until(
                lambda: _rows(monitor, "SELECT wait_event_type FROM pg_stat_activity "
                                       "WHERE pid = %s", (a_pid,)),
                lambda r: r == [("Lock",)], timeout_s=60, interval_s=0.5,
                description="session A blocked on the row lock session B holds")
            fut_b = pool.submit(_attempt, b, "UPDATE s2r_ledger SET owner = 'B' WHERE id = 1")
            out_a = fut_a.result(timeout=150)
            out_b = fut_b.result(timeout=150)
        outcomes = {"A": out_a, "B": out_b}
        victims = sorted(k for k, v in outcomes.items() if v[0] == "err")
        assert len(victims) == 1, (
            f"a two-session lock cycle must victimise EXACTLY one session; outcomes {outcomes!r}")
        victim = victims[0]
        winner = "A" if victim == "B" else "B"
        assert outcomes[victim] == ("err", "40P01"), (
            f"the deadlock victim must be cancelled with SQLSTATE 40P01 deadlock_detected; "
            f"outcomes {outcomes!r}")
        assert outcomes[winner] == ("ok", None), f"the survivor must proceed; {outcomes!r}"
        (a if victim == "A" else b).rollback()
        (a if winner == "A" else b).commit()
        final = _rows(monitor, "SELECT id, owner FROM s2r_ledger ORDER BY id")
        assert final == [(1, winner), (2, winner)], (
            f"after commit the survivor ({winner}) owns both rows and none of the victim's "
            f"writes survive; a third session reads {final!r}")
    finally:
        for c in (b, a, monitor):
            c.close()


def _engine_beats(open_conn):
    """Every SQL beat, against any reachable PostgreSQL. ``open_conn(autocommit, app_name)``."""
    main = open_conn(True, "s2r-engine-truth")
    try:
        _unique_beat(main)
        _fk_beat(main)
    finally:
        main.close()
    _nowait_beat(open_conn)
    _deadlock_beat(open_conn)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """Aurora PostgreSQL refuses unique (23505), FK (23503), NOWAIT (55P03) and deadlock (40P01)
    writes, each beside a positive control; CASCADE removes only dependents; one deadlock victim.
    Reference: https://www.postgresql.org/docs/current/errcodes-appendix.html"""
    # One cluster carries all four refusals: each Aurora cluster costs ~15-20 min to create+delete.
    rds = ctx.client("rds")
    ver = _default_engine_version(rds, _ENGINE)
    version = ver["EngineVersion"]
    klass = _orderable_class(rds, _ENGINE, version)
    password = _password()
    try:
        subnet_group, sg_id = _network(ctx)

        cluster_id = ctx.unique_name("sim2real-behav-apg-")
        rds.create_db_cluster(
            DBClusterIdentifier=cluster_id, Engine=_ENGINE, EngineVersion=version,
            MasterUsername=_ADMIN, MasterUserPassword=password, DatabaseName=_DB,
            DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
            BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_cluster(rds, cluster_id))

        inst_id = f"{cluster_id}-w"
        rds.create_db_instance(
            DBInstanceIdentifier=inst_id, DBClusterIdentifier=cluster_id, Engine=_ENGINE,
            DBInstanceClass=klass, PubliclyAccessible=False, Tags=_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

        _poll_until(lambda: _instance(rds, inst_id),
                    lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                    timeout_s=_budget_s(ctx, 1800), interval_s=2, ctx=ctx,
                    description=f"aurora writer {inst_id} reaching 'available'")
        cluster = _poll_until(lambda: _cluster(rds, cluster_id),
                              lambda c: c is not None and c.get("Status") == "available",
                              timeout_s=_budget_s(ctx, 600), interval_s=2, ctx=ctx,
                              description=f"aurora cluster {cluster_id} reaching 'available'")
        host, port = cluster["Endpoint"], cluster["Port"]
        host_dial, port_dial = ctx.endpoint_host(host, int(port))

        # The writer endpoint's DNS can lag 'available'; the first connect is the poll.
        _poll_until(lambda: _try_connect(host_dial, port_dial, password), lambda r: r == "connected",
                    timeout_s=_budget_s(ctx, 300), interval_s=2, ctx=ctx,
                    description=f"a TLS SQL session on cluster endpoint {host}")

        _engine_beats(lambda autocommit, app: _pg_connect(
            host_dial, port_dial, password, autocommit=autocommit, application_name=app))
    finally:
        # Drain teardown INSIDE the check budget: the harness's own cleanup is bounded at 60s on a
        # daemon thread, which dies with the process — cluster and network deletes take minutes.
        ctx.run_cleanups()


def _try_connect(host, port, password):
    try:
        conn = _pg_connect(host, port, password, autocommit=True)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — polled; the deadline message quotes it
        return f"not yet: {exc!r}"[:300]
    try:
        return "connected" if _rows(conn, "SELECT 1") == [(1,)] else "SELECT 1 wrong"
    finally:
        conn.close()


# AWS-managed ENIs of resources deleted asynchronously keep a subnet/SG/VPC delete failing with
# DependencyViolation for a while, so teardown waits (bounded) for them and retries.
_NET_TEARDOWN_S = 1260.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
