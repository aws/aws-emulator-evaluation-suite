"""deep-rds-sql-truth-mysql-replica-write-rejected-read-only."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deep-rds-sql-truth-mysql-replica-write-rejected-read-only"
GROUP = "read-replica"
SERVICES = ["rds"]

_DB = "sqltruth"
_ADMIN = "sim2real"
_PORT = 3306
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deep-rds-sql-truth-mysql-replica"},
]
#: ER_OPTION_PREVENTS_STATEMENT — "The MySQL server is running with the --read-only option so it
#: cannot execute this statement".
_ER_OPTION_PREVENTS_STATEMENT = 1290
_READ_ONLY_OPTION = "--read-only"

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
        Description="sim2real RDS SQL-truth data plane", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name, DBSubnetGroupDescription="sim2real SQL-truth subnets",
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
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} disappearing")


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


def _my_connect(host, port, password):
    import pymysql

    return pymysql.connect(host=host, port=int(port), user=_ADMIN, password=password,
                           database=_DB, connect_timeout=30, autocommit=True)


def _sql_rows(conn, statement, params=None):
    with conn.cursor() as cur:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


def _rows_on(host, port, password, statement, params=None):
    """A fresh connection per read, so a replica read can never be served from a stale session."""
    conn = _my_connect(host, port, password)
    try:
        return _sql_rows(conn, statement, params)
    finally:
        conn.close()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A MySQL read replica shows source rows, reports @@read_only = 1, refuses an INSERT with errno
    1290 naming --read-only (row absent on both sides), and still replicates later source writes.
    """
    rds = ctx.client("rds")
    engine = "mysql"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    src_id = ctx.unique_name("sim2real-behav-mysrc-")
    rds.create_db_instance(
        DBInstanceIdentifier=src_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_ADMIN,
        MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=1, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))
    src = _poll_until(
        lambda: _instance(rds, src_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=_budget_s(ctx, 1500), interval_s=2, ctx=ctx, description=f"source {src_id} reaching 'available'")
    src_host, src_port = src["Endpoint"]["Address"], src["Endpoint"]["Port"]
    src_host_dial, src_port_dial = ctx.endpoint_host(src_host, int(src_port))

    table = "t_" + ctx.unique_name("r").replace("-", "_")[-20:]
    conn = _my_connect(src_host_dial, src_port_dial, password)
    try:
        ro = _sql_rows(conn, "SELECT @@global.read_only")
        assert ro == [(0,)], f"the source must be writable (@@read_only 0); got {ro!r}"
        _sql_rows(conn, f"CREATE TABLE {table} (id INT PRIMARY KEY, note VARCHAR(64))")
        _sql_rows(conn, f"INSERT INTO {table} VALUES (1, 'before-replica')")
        seeded = _sql_rows(conn, f"SELECT id, note FROM {table} ORDER BY id")
        assert seeded == [(1, "before-replica")], f"the source must hold its write; got {seeded!r}"
    finally:
        conn.close()

    rep_id = ctx.unique_name("sim2real-behav-myrep-")
    rds.create_db_instance_read_replica(
        DBInstanceIdentifier=rep_id, SourceDBInstanceIdentifier=src_id, DBInstanceClass=klass,
        PubliclyAccessible=False, VpcSecurityGroupIds=[sg_id], Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, rep_id))
    rep = _poll_until(
        lambda: _instance(rds, rep_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=_budget_s(ctx, 1800), interval_s=2, ctx=ctx, description=f"replica {rep_id} reaching 'available'")
    assert rep.get("ReadReplicaSourceDBInstanceIdentifier") == src_id, (
        f"the replica must name {src_id!r} as its source; got "
        f"{rep.get('ReadReplicaSourceDBInstanceIdentifier')!r}")
    rep_host, rep_port = rep["Endpoint"]["Address"], rep["Endpoint"]["Port"]
    assert rep_host != src_host, f"replica and source must be distinct endpoints; both {rep_host!r}"
    rep_host_dial, rep_port_dial = ctx.endpoint_host(rep_host, int(rep_port))

    # --- 4. visibility on the replica, polled.
    select = f"SELECT id, note FROM {table} ORDER BY id"
    seen = _poll_until(lambda: _rows_on(rep_host_dial, rep_port_dial, password, select),
                       lambda r: r == [(1, "before-replica")], timeout_s=_budget_s(ctx, 600), interval_s=2, ctx=ctx,
                       description="the source row becoming readable on the replica")
    assert seen == [(1, "before-replica")], f"replica rows {seen!r}"
    rep_ro = _rows_on(rep_host_dial, rep_port_dial, password, "SELECT @@global.read_only")
    assert rep_ro == [(1,)], f"the replica must report @@read_only 1; got {rep_ro!r}"

    # --- 5. negative: a write on the replica.
    import pymysql

    rconn = _my_connect(rep_host_dial, rep_port_dial, password)
    try:
        refusal = None
        try:
            _sql_rows(rconn, f"INSERT INTO {table} VALUES (2, 'written-on-replica')")
        except pymysql.MySQLError as exc:
            refusal = exc
        assert refusal is not None, (
            "real AWS refuses an INSERT on a MySQL read replica, but it was ACCEPTED")
        errno, text = refusal.args[0], str(refusal.args[1]) if len(refusal.args) > 1 else ""
        assert errno == _ER_OPTION_PREVENTS_STATEMENT, (
            f"the replica must refuse with MySQL errno {_ER_OPTION_PREVENTS_STATEMENT}; got "
            f"{errno!r}: {text!r}")
        assert _READ_ONLY_OPTION in text, (
            f"the refusal must name the {_READ_ONLY_OPTION} option; got {text!r}")
        # --- 6. effect absent, on the replica (same session) and on the source (independent).
        rep_rows = _sql_rows(rconn, select)
        assert rep_rows == [(1, "before-replica")], (
            f"the refused INSERT must leave the replica unchanged; got {rep_rows!r}")
    finally:
        rconn.close()
    src_rows = _rows_on(src_host_dial, src_port_dial, password, select)
    assert src_rows == [(1, "before-replica")], (
        f"a write refused on the replica must not appear on the source; got {src_rows!r}")

    # --- 7. replication still flows after the refusal.
    conn = _my_connect(src_host_dial, src_port_dial, password)
    try:
        _sql_rows(conn, f"INSERT INTO {table} VALUES (3, 'after-refusal')")
    finally:
        conn.close()
    after = _poll_until(lambda: _rows_on(rep_host_dial, rep_port_dial, password, select),
                        lambda r: r == [(1, "before-replica"), (3, "after-refusal")],
                        timeout_s=_budget_s(ctx, 600), interval_s=2, ctx=ctx,
                        description="a post-refusal source write arriving on the replica")
    assert after == [(1, "before-replica"), (3, "after-refusal")], f"replica rows {after!r}"


# Async deletes (ELB, endpoint, instance, ...) leave ENIs behind, so DeleteSubnet/SecurityGroup/Vpc
# fail DependencyViolation for a while: wait (bounded) for the ENIs to go and retry within the
# window, then raise naming the ENIs still attached.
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
