"""deep-rds-1-rds-engine-truth-mysql-constraint-lock-and-charset-violations-rejected."""

from __future__ import annotations

import concurrent.futures
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-rds-1-rds-engine-truth-mysql-constraint-lock-and-charset-violations-rejected"
GROUP = "engine-truth"
SERVICES = ["rds"]

_DB = "enginetruth"
_ADMIN = "sim2real"
_PORT = 3306
_ENGINE = "mysql"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deep-rds-1-rds-engine-truth-mysql"},
]
_EMOJI = "\U0001F600"  # GRINNING FACE, outside the BMP: 4 bytes in UTF-8 (F0 9F 98 80)


# ===== helpers =====
def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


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


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True),
        "DBInstanceNotFound", what=f"db instance {inst_id}")
    try:
        _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500,
                    interval_s=20, description=f"db instance {inst_id} disappearing")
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
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable class for {engine} {version}: {sorted(classes)!r}")


def _my_connect(host, port, password, *, autocommit):
    import pymysql

    return pymysql.connect(host=host, port=int(port), user=_ADMIN, password=password,
                           database=_DB, charset="utf8mb4", connect_timeout=30,
                           autocommit=autocommit)


def _rows(conn, statement, params=None):
    with conn.cursor() as cur:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


def _exec(conn, statement, params=None):
    """-> affected row count."""
    with conn.cursor() as cur:
        return cur.execute(statement, params)


def _refusal(conn, statement, params=None):
    """Run a statement that MUST be refused -> (errno, message).

    Raises when the engine ACCEPTS it, rather than returning a sentinel: an accepted write is the
    strongest possible signal, and it must not read like a mere error-number mismatch."""
    import pymysql

    try:
        with conn.cursor() as cur:
            cur.execute(statement, params)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1] if len(exc.args) > 1 else None
    raise AssertionError(f"the engine ACCEPTED a statement it must refuse: {statement!r} {params!r}")


def _attempt(conn, statement, params=None):
    """-> ('ok', None) or ('err', errno). Used where WHICH session fails is the subject."""
    import pymysql

    try:
        with conn.cursor() as cur:
            cur.execute(statement, params)
        return ("ok", None)
    except pymysql.err.MySQLError as exc:
        return ("err", exc.args[0])
# ===== end helpers =====


def _unique_beat(conn):
    _exec(conn, "CREATE TABLE s2r_users (id INT AUTO_INCREMENT PRIMARY KEY, "
                "email VARCHAR(64) NOT NULL, UNIQUE KEY s2r_users_email_uq (email)) ENGINE=InnoDB")
    # positive control: two distinct keys are both admitted
    for email in ("ada@example.com", "bob@example.com"):
        landed = _exec(conn, "INSERT INTO s2r_users (email) VALUES (%s)", (email,))
        assert landed == 1, f"control insert of {email!r} must land; affected {landed!r}"
    # negative: the colliding key
    refused = _refusal(conn, "INSERT INTO s2r_users (email) VALUES (%s)", ("ada@example.com",))
    assert refused == (1062, "Duplicate entry 'ada@example.com' for key "
                             "'s2r_users.s2r_users_email_uq'"), (
        f"a duplicate key on a UNIQUE index must be refused with MySQL error 1062 naming the "
        f"value and the index; got {refused!r}")
    # effect absent
    left = _rows(conn, "SELECT email, COUNT(*) FROM s2r_users GROUP BY email ORDER BY email")
    assert left == [("ada@example.com", 1), ("bob@example.com", 1)], (
        f"the refused duplicate must leave exactly one row per key; table holds {left!r}")


def _fk_beat(conn):
    _exec(conn, "CREATE TABLE s2r_parent (id INT PRIMARY KEY) ENGINE=InnoDB")
    _exec(conn, "CREATE TABLE s2r_child (id INT PRIMARY KEY, parent_id INT NOT NULL, "
                "CONSTRAINT s2r_child_parent_fk FOREIGN KEY (parent_id) "
                "REFERENCES s2r_parent (id) ON DELETE CASCADE) ENGINE=InnoDB")
    _exec(conn, "INSERT INTO s2r_parent (id) VALUES (1), (2)")
    # positive control: children naming existing parents are admitted
    added = _exec(conn, "INSERT INTO s2r_child (id, parent_id) VALUES (10, 1), (11, 1), (20, 2)")
    assert added == 3, f"the three control child rows must land; affected {added!r}"
    # negative: a child naming no parent
    refused = _refusal(conn, "INSERT INTO s2r_child (id, parent_id) VALUES (99, 777)")
    assert refused[0] == 1452, (
        f"a child row naming a nonexistent parent must be refused with MySQL error 1452; "
        f"got {refused!r}")
    assert "`s2r_child_parent_fk`" in (refused[1] or ""), (
        f"the 1452 message must name the violated constraint s2r_child_parent_fk; got {refused!r}")
    assert _rows(conn, "SELECT COUNT(*) FROM s2r_child WHERE id = 99") == [(0,)], (
        "the refused orphan must not have been written")
    # ON DELETE CASCADE removes the dependents of the deleted parent — and only those
    deleted = _exec(conn, "DELETE FROM s2r_parent WHERE id = 1")
    assert deleted == 1, f"deleting parent 1 must report one row deleted; got {deleted!r}"
    survivors = _rows(conn, "SELECT id, parent_id FROM s2r_child ORDER BY id")
    assert survivors == [(20, 2)], (
        f"ON DELETE CASCADE must remove parent 1's children (10, 11) and keep parent 2's (20); "
        f"s2r_child now holds {survivors!r}")


def _nowait_beat(open_conn):
    setup = open_conn(True)
    holder = open_conn(False)
    contender = open_conn(False)
    try:
        _exec(setup, "CREATE TABLE s2r_seats (id INT PRIMARY KEY, taken_by VARCHAR(16)) "
                     "ENGINE=InnoDB")
        _exec(setup, "INSERT INTO s2r_seats (id, taken_by) VALUES (1, NULL), (2, NULL)")
        _exec(holder, "BEGIN")
        held = _rows(holder, "SELECT id FROM s2r_seats WHERE id = 1 FOR UPDATE")
        assert held == [(1,)], f"the holder must lock seat 1; got {held!r}"
        _exec(contender, "BEGIN")
        # positive control: an UNHELD row is locked immediately under NOWAIT
        free = _rows(contender, "SELECT id FROM s2r_seats WHERE id = 2 FOR UPDATE NOWAIT")
        assert free == [(2,)], f"NOWAIT on the unheld seat 2 must succeed; got {free!r}"
        # negative: the held row is refused immediately, not waited on
        started = time.monotonic()
        refused = _refusal(contender, "SELECT id FROM s2r_seats WHERE id = 1 FOR UPDATE NOWAIT")
        waited = time.monotonic() - started
        assert refused[0] == 3572, (
            f"FOR UPDATE NOWAIT on a row another transaction holds must be refused with MySQL "
            f"error 3572 ER_LOCK_NOWAIT; got {refused!r}")
        # elapsed-bound: NOWAIT is defined to refuse at once, never to queue on the lock.
        assert waited < 20, f"NOWAIT must not wait on the lock; it took {waited:.1f}s"
        contender.rollback()
        # the refusal leaves the holder's lock (and transaction) intact
        _exec(holder, "UPDATE s2r_seats SET taken_by = 'holder' WHERE id = 1")
        holder.commit()
        # restore: once the holder commits, the same NOWAIT lock is granted
        _exec(contender, "BEGIN")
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
    monitor = open_conn(True)
    a = open_conn(False)
    b = open_conn(False)
    try:
        _exec(monitor, "CREATE TABLE s2r_ledger (id INT PRIMARY KEY, owner VARCHAR(8) NOT NULL) "
                       "ENGINE=InnoDB")
        _exec(monitor, "INSERT INTO s2r_ledger (id, owner) VALUES (1, 'init'), (2, 'init')")
        # a bound on every wait so a deadlock the engine never detects surfaces as a different
        # error (1205 lock wait timeout) instead of hanging the check
        for c in (a, b):
            _exec(c, "SET SESSION innodb_lock_wait_timeout = 60")
        a_id = a.thread_id()
        _exec(a, "BEGIN")
        _exec(b, "BEGIN")
        _exec(a, "UPDATE s2r_ledger SET owner = 'A' WHERE id = 1")
        _exec(b, "UPDATE s2r_ledger SET owner = 'B' WHERE id = 2")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(_attempt, a, "UPDATE s2r_ledger SET owner = 'A' WHERE id = 2")
            _poll_until(
                lambda: _rows(monitor, "SELECT trx_state FROM information_schema.INNODB_TRX "
                                       "WHERE trx_mysql_thread_id = %s", (a_id,)),
                lambda r: r == [("LOCK WAIT",)], timeout_s=60, interval_s=0.5,
                description="session A blocked on the row lock session B holds")
            fut_b = pool.submit(_attempt, b, "UPDATE s2r_ledger SET owner = 'B' WHERE id = 1")
            out_a = fut_a.result(timeout=120)
            out_b = fut_b.result(timeout=120)
        outcomes = {"A": out_a, "B": out_b}
        victims = sorted(k for k, v in outcomes.items() if v[0] == "err")
        assert len(victims) == 1, (
            f"a two-session lock cycle must victimise EXACTLY one session; outcomes {outcomes!r}")
        victim = victims[0]
        winner = "A" if victim == "B" else "B"
        assert outcomes[victim] == ("err", 1213), (
            f"the deadlock victim must be refused with MySQL error 1213 ER_LOCK_DEADLOCK; "
            f"outcomes {outcomes!r}")
        assert outcomes[winner] == ("ok", None), f"the survivor must proceed; {outcomes!r}"
        # InnoDB rolls the victim's whole transaction back; the rollback here just ends it
        (a if victim == "A" else b).rollback()
        (a if winner == "A" else b).commit()
        final = _rows(monitor, "SELECT id, owner FROM s2r_ledger ORDER BY id")
        assert final == [(1, winner), (2, winner)], (
            f"after commit the survivor ({winner}) owns both rows and none of the victim's "
            f"writes survive; a third session reads {final!r}")
    finally:
        for c in (b, a, monitor):
            c.close()


def _charset_beat(conn):
    _exec(conn, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION'")
    mode = _rows(conn, "SELECT @@SESSION.sql_mode")
    assert mode == [("STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION",)], f"sql_mode read back {mode!r}"
    _exec(conn, "CREATE TABLE s2r_notes3 (id INT PRIMARY KEY, body VARCHAR(16) "
                "CHARACTER SET utf8 NOT NULL) ENGINE=InnoDB")
    _exec(conn, "CREATE TABLE s2r_notes4 (id INT PRIMARY KEY, body VARCHAR(16) "
                "CHARACTER SET utf8mb4 NOT NULL) ENGINE=InnoDB")
    charsets = _rows(conn, "SELECT TABLE_NAME, CHARACTER_SET_NAME FROM information_schema.COLUMNS "
                           "WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME = 'body' "
                           "AND TABLE_NAME IN ('s2r_notes3', 's2r_notes4') ORDER BY TABLE_NAME")
    assert charsets == [("s2r_notes3", "utf8mb3"), ("s2r_notes4", "utf8mb4")], (
        f"'utf8' must resolve to the 3-byte utf8mb3 and utf8mb4 stay utf8mb4; got {charsets!r}")
    # positive control: a 3-byte BMP character (EURO SIGN) fits the utf8 column
    landed3 = _exec(conn, "INSERT INTO s2r_notes3 (id, body) VALUES (1, %s)", ("€",))
    assert landed3 == 1, f"the utf8 column must admit a 3-byte character; affected {landed3!r}"
    stored3 = _rows(conn, "SELECT HEX(body) FROM s2r_notes3 WHERE id = 1")
    assert stored3 == [("E282AC",)], f"the euro sign must store as E282AC; got {stored3!r}"
    # negative: the 4-byte emoji is refused by the utf8 column
    refused = _refusal(conn, "INSERT INTO s2r_notes3 (id, body) VALUES (2, %s)", (_EMOJI,))
    assert refused[0] == 1366, (
        f"a 4-byte character into a utf8 (utf8mb3) column under STRICT_TRANS_TABLES must be "
        f"refused with MySQL error 1366; got {refused!r}")
    count3 = _rows(conn, "SELECT COUNT(*) FROM s2r_notes3")
    assert count3 == [(1,)], f"the refused emoji row must not have been written; count {count3!r}"
    # contrast: strict mode is what turns the lossy conversion into a refusal — without it the
    # same insert is ADMITTED with warning 1366 and the character is replaced by '?' (3F)
    _exec(conn, "SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION'")
    lossy = _exec(conn, "INSERT INTO s2r_notes3 (id, body) VALUES (3, %s)", (_EMOJI,))
    warnings = _rows(conn, "SHOW WARNINGS")
    assert lossy == 1 and warnings == [
        ("Warning", 1366, "Incorrect string value: '\\xF0\\x9F\\x98\\x80' for column 'body' "
                          "at row 1")], (
        f"outside strict mode the emoji insert must be admitted with warning 1366; affected "
        f"{lossy!r}, warnings {warnings!r}")
    mangled = _rows(conn, "SELECT HEX(body) FROM s2r_notes3 WHERE id = 3")
    assert mangled == [("3F",)], f"the non-strict write must store '?' (3F); got {mangled!r}"
    _exec(conn, "SET SESSION sql_mode = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION'")
    # the equivalent utf8mb4 column admits it, byte-exact
    landed4 = _exec(conn, "INSERT INTO s2r_notes4 (id, body) VALUES (2, %s)", (_EMOJI,))
    assert landed4 == 1, f"the utf8mb4 column must admit the emoji; affected {landed4!r}"
    stored4 = _rows(conn, "SELECT body, HEX(body), CHAR_LENGTH(body), LENGTH(body) "
                          "FROM s2r_notes4 WHERE id = 2")
    assert stored4 == [(_EMOJI, "F09F9880", 1, 4)], (
        f"the utf8mb4 column must store the emoji as one 4-byte character F09F9880 and return it "
        f"unchanged; got {stored4!r}")


def _engine_beats(open_conn):
    """Every SQL beat, against any reachable MySQL 8. ``open_conn(autocommit)``."""
    main = open_conn(True)
    try:
        _unique_beat(main)
        _fk_beat(main)
        _charset_beat(main)
    finally:
        main.close()
    _nowait_beat(open_conn)
    _deadlock_beat(open_conn)


def _try_connect(host, port, password):
    try:
        conn = _my_connect(host, port, password, autocommit=True)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 — polled; the deadline message quotes it
        return f"not yet: {exc!r}"[:300]
    try:
        return "connected" if _rows(conn, "SELECT 1") == [(1,)] else "SELECT 1 wrong"
    finally:
        conn.close()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """RDS MySQL's InnoDB engine refuses duplicate-key, orphan-FK, NOWAIT-on-held-row, deadlock and
    4-byte-into-utf8 writes with their own MySQL error numbers, each beside a positive control
    that the well-formed write is admitted."""
    rds = ctx.client("rds")
    ver = _default_engine_version(rds, _ENGINE)
    version = ver["EngineVersion"]
    klass = _orderable_class(rds, _ENGINE, version)
    password = _password()
    try:
        subnet_group, sg_id = _network(ctx)

        inst_id = ctx.unique_name("sim2real-behav-my-")
        rds.create_db_instance(
            DBInstanceIdentifier=inst_id, Engine=_ENGINE, EngineVersion=version,
            DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_ADMIN,
            MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
            VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, PubliclyAccessible=False,
            DeletionProtection=False, Tags=_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

        inst = _poll_until(lambda: _instance(rds, inst_id),
                           lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                           timeout_s=1800, interval_s=20,
                           description=f"db instance {inst_id} reaching 'available'")
        host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
        host_dial, port_dial = ctx.endpoint_host(host, int(port))

        _poll_until(lambda: _try_connect(host_dial, port_dial, password), lambda r: r == "connected",
                    timeout_s=300, interval_s=10,
                    description=f"a SQL session on instance endpoint {host}")

        _engine_beats(lambda autocommit: _my_connect(host_dial, port_dial, password, autocommit=autocommit))
    finally:
        # Drain teardown INSIDE the check budget: the runner's own cleanup is bounded at 60s on a
        # daemon thread, which dies with the process — instance and network deletes take minutes.
        ctx.run_cleanups()


# AWS-managed ENIs of resources in the VPC are released asynchronously after their delete returns,
# so network deletes wait (bounded) for them and retry DependencyViolation within one shared window.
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
