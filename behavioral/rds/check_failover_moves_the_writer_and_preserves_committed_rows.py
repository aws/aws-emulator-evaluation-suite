"""failover-moves-the-writer-and-preserves-committed-rows."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-moves-the-writer-and-preserves-committed-rows"
GROUP = 'high-availability'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_failover"
_ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "cluster-failover-durability"},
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
    """DescribeDBInstances for one id, or None when it does not exist."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cl_id):
    """DescribeDBClusters for one id, or None when it does not exist."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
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


def _teardown_deadline(teardown):
    """The run's one teardown deadline: 1740 s from the first delete, inside the suite's 1800 s
    cleanup budget."""
    if "deadline" not in teardown:
        teardown["deadline"] = time.monotonic() + 1740.0
    return teardown["deadline"]


def _delete_instance(rds, inst_id, teardown):
    """Delete a cluster member, retried while a failover or reboot still holds it."""
    _delete_when_released(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), teardown,
    )


def _delete_cluster(rds, cl_id, teardown):
    """Delete the cluster with no final snapshot, retried until its members are deleting, then
    wait until it is gone (so are its members), which releases its subnet and security groups."""
    _delete_when_released(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True),
        ("InvalidDBClusterStateFault",), ("DBClusterNotFoundFault",), teardown,
    )
    deadline = _teardown_deadline(teardown)
    left = _poll(lambda: _cluster(rds, cl_id), lambda c: c is None,
                 timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
    if left is not None:
        raise RuntimeError(f"cluster {cl_id} still exists at the teardown deadline")


def _delete_sg(ec2, sg_id, teardown):
    """Delete a security group, retrying while a deleting cluster still holds it."""
    _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), teardown,
    )


def _open_sg(ctx, port, teardown):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id, teardown))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _pg_connect(host, port, dbname):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=20,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _connect_writer(host, port, dbname, *, timeout_s=600, interval_s=15):
    """A connection to *host* that lands on a node reporting pg_is_in_recovery() = FALSE.

    The node a cluster endpoint reaches is fixed when the connection resolves its DNS name, and
    after a failover that record is repointed at the promoted member, so each attempt opens a new
    connection. A window that never yields a writer is an AssertionError.
    """
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        candidate = None
        try:
            candidate = _pg_connect(host, port, dbname)
            in_recovery = _sql_rows(candidate, "SELECT pg_is_in_recovery()")
            if in_recovery == [(False,)]:
                return candidate
            last = f"pg_is_in_recovery() = {in_recovery!r}"
        except (AssertionError, ImportError):
            if candidate is not None:
                candidate.close()
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint repointing, retried below
            last = repr(exc)
        if candidate is not None:
            try:
                candidate.close()
            except Exception:  # noqa: BLE001 — best-effort
                pass
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no connection to {host}:{port} landed on a writable node within {timeout_s}s; "
                f"the last attempt saw {last}"
            )
        time.sleep(interval_s)
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """After FailoverDBCluster the cluster endpoint writes on the PROMOTED member and every row
    committed before the failover is still readable: durability across a promotion, not only the
    control-plane IsClusterWriter flip."""
    rds = ctx.client("rds")
    engine = "aurora-postgresql"
    version = _default_engine_version(rds, engine)

    # One teardown deadline for this run's deletes.
    teardown = {}
    sg_id = _open_sg(ctx, 5432, teardown)
    cl_id = ctx.unique_name("sim2real-behav-clus-")
    subnet_group = _network_db_subnet_group(ctx, rds, teardown)
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id,
        Engine=engine,
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        BackupRetentionPeriod=1,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    # Registered FIRST -> torn down LAST, once both members are deleting.
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id, teardown))

    member_a = ctx.unique_name("sim2real-behav-wrtr-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_a,
        DBClusterIdentifier=cl_id,
        Engine=engine,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, member_a, teardown))

    member_b = ctx.unique_name("sim2real-behav-rdr-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_b,
        DBClusterIdentifier=cl_id,
        Engine=engine,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    # Registered LAST -> torn down FIRST.
    ctx.on_cleanup(lambda: _delete_instance(rds, member_b, teardown))

    _wait_instance_available(rds, member_a)
    _wait_instance_available(rds, member_b)
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available"
        and len(c.get("DBClusterMembers") or []) == 2
        and all(m.get("DBClusterParameterGroupStatus") in (None, "in-sync")
                for m in c["DBClusterMembers"]),
        timeout_s=600,
    )
    assert cluster is not None, f"cluster {cl_id} disappeared while provisioning"
    assert cluster["Status"] == "available", (
        f"cluster {cl_id} did not reach 'available'; status {cluster['Status']!r}"
    )
    endpoint = cluster["Endpoint"]
    port = cluster.get("Port") or 5432
    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))
    members = {m["DBInstanceIdentifier"]: m for m in cluster["DBClusterMembers"]}
    assert set(members) == {member_a, member_b}, (
        f"the cluster must list both members; it lists {sorted(members)!r}"
    )
    writers_before = sorted(i for i, m in members.items() if m.get("IsClusterWriter"))
    assert len(writers_before) == 1, (
        f"exactly one member must be IsClusterWriter before the failover; got {writers_before!r}"
    )
    writer_before = writers_before[0]
    target = member_b if writer_before == member_a else member_a

    # --- Commit three rows through the cluster (writer) endpoint.
    conn = _connect_writer(endpoint_dial, port_dial, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _ROWS, (
            f"the rows that must survive the failover were not committed first: {seeded!r}"
        )
    finally:
        conn.close()

    # --- The failover itself.
    rds.failover_db_cluster(DBClusterIdentifier=cl_id, TargetDBInstanceIdentifier=target)
    after = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available" and any(
            m.get("IsClusterWriter") and m["DBInstanceIdentifier"] != writer_before
            for m in c.get("DBClusterMembers") or []
        ),
        timeout_s=600,
        interval_s=15,
    )
    assert after is not None, f"cluster {cl_id} disappeared during the failover"
    members_after = {m["DBInstanceIdentifier"]: m for m in after.get("DBClusterMembers") or []}
    writers_after = sorted(i for i, m in members_after.items() if m.get("IsClusterWriter"))
    assert len(writers_after) == 1, (
        f"exactly one member must be IsClusterWriter after the failover; got {writers_after!r}"
    )
    writer_after = writers_after[0]
    assert writer_after != writer_before, (
        f"the writer did not move: {writer_before!r} -> {writer_after!r} after "
        f"FailoverDBCluster targeting {target!r}"
    )
    assert members_after[writer_before].get("IsClusterWriter") is False, (
        f"the demoted member {writer_before!r} still reports IsClusterWriter true"
    )
    _wait_instance_available(rds, member_a, timeout_s=600)
    _wait_instance_available(rds, member_b, timeout_s=600)

    # --- The data plane after the promotion: nothing lost, and writable again.
    conn = _connect_writer(endpoint_dial, port_dial, _DB, timeout_s=600)
    try:
        rows = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert rows == _ROWS, (
            f"rows committed before the failover were lost: the promoted writer returns {rows!r}, "
            f"expected {_ROWS!r}"
        )
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'delta')")
        post = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} WHERE id = 4")
        assert post == [(4, "delta")], (
            f"the promoted writer will not accept a write: {post!r}"
        )
        total = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")
        assert total == [(4,)], (
            f"the promoted writer must hold the three pre-failover rows plus the new one; it "
            f"holds {total!r}"
        )
    finally:
        conn.close()


def _network_db_subnet_group(ctx, client, teardown) -> str:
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
            teardown,
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, teardown, interval_s=2.0, settled=None):
    """Delete, retrying while a resource that is being deleted still uses it, to the run's
    teardown deadline; done on a gone code or once settled() holds after a busy code, other errors
    raise."""
    deadline = _teardown_deadline(teardown)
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
