"""aurora-clone-copy-on-write-isolation."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-clone-copy-on-write-isolation"
GROUP = "aurora-cloning"
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_clone_src"
_SEED_ROWS = [(1, "alpha"), (2, "beta")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "aurora-clone-copy-on-write-isolation"},
]


# ===== helpers =====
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


def _cluster(rds, cl_id):
    """DescribeDBClusters for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it does not exist."""
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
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


def _wait_cluster_available(rds, cl_id, *, timeout_s=1200):
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available",
        timeout_s=timeout_s,
    )
    assert cluster is not None, f"cluster {cl_id} vanished while waiting for 'available'"
    assert cluster["Status"] == "available", (
        f"cluster {cl_id} did not reach 'available' within {timeout_s}s; "
        f"last status {cluster['Status']!r}"
    )
    return cluster


def _teardown_deadline(teardown):
    """The run's one teardown deadline, inside the suite's cleanup budget."""
    if "deadline" not in teardown:
        teardown["deadline"] = time.monotonic() + 1740.0
    return teardown["deadline"]


def _delete_when_released(delete, busy_codes, gone_codes, teardown, interval_s=2.0):
    """Delete, retrying while a resource that is being deleted still uses it, to the run's
    teardown deadline; done on a gone code, other errors raise."""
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
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _delete_instance(rds, inst_id, teardown):
    _delete_when_released(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), teardown,
    )


def _delete_cluster(rds, cl_id, teardown):
    """Delete the cluster with no final snapshot, then wait until it (and its members) are gone,
    which releases its subnet and security groups."""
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
    _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), teardown,
    )


def _open_sg(ctx, port, teardown):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora data-plane connectivity",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id, teardown))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _network_db_subnet_group(ctx, client, teardown) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
        ("DBSubnetGroupNotFoundFault",), teardown,
    ))
    return name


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


def _sql_rows(conn, statement, params=None):
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _connect_with_retry(host, port, dbname, *, timeout_s=600, interval_s=2):
    """A fresh connection to *host*, retried while the endpoint is not yet accepting sessions."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except Exception as exc:  # noqa: BLE001 — a just-promoted endpoint refuses briefly
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no connection to {host}:{port} succeeded within {timeout_s}s; last {exc!r}"
                )
        time.sleep(interval_s)
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A copy-on-write Aurora clone (RestoreDBClusterToPointInTime, RestoreType copy-on-write)
    sees every row the source held at clone time; a later write on either side stays invisible
    on the other, so the two storage volumes have diverged.
    """
    rds = ctx.client("rds")
    engine = "aurora-postgresql"
    version = _default_engine_version(rds, engine)

    teardown = {}
    sg_id = _open_sg(ctx, 5432, teardown)
    subnet_group = _network_db_subnet_group(ctx, rds, teardown)

    # --- The source cluster, seeded with two committed rows.
    src_cl_id = ctx.unique_name("sim2real-behav-srcclus-")
    rds.create_db_cluster(
        DBClusterIdentifier=src_cl_id,
        Engine=engine,
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
        BackupRetentionPeriod=1,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, src_cl_id, teardown))

    src_inst_id = ctx.unique_name("sim2real-behav-srcwrt-")
    rds.create_db_instance(
        DBInstanceIdentifier=src_inst_id,
        DBClusterIdentifier=src_cl_id,
        Engine=engine,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, src_inst_id, teardown))

    _wait_instance_available(rds, src_inst_id)
    src_cluster = _wait_cluster_available(rds, src_cl_id)
    src_endpoint, src_port = ctx.endpoint_host(
        src_cluster["Endpoint"], int(src_cluster.get("Port") or 5432)
    )

    conn = _connect_with_retry(src_endpoint, src_port, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta')")
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _SEED_ROWS, (
            f"the rows the clone must see were not committed on the source first: {seeded!r}"
        )
        committed_at = _sql_rows(conn, "SELECT now()")[0][0]
    finally:
        conn.close()

    # --- The clone point must follow the seed commit, so the clone is taken after it.
    restorable = _poll(
        lambda: (_cluster(rds, src_cl_id) or {}).get("LatestRestorableTime"),
        lambda t: t is not None and t >= committed_at,
        timeout_s=900,
    )
    assert restorable is not None and restorable >= committed_at, (
        f"the source's LatestRestorableTime must pass the seed commit at {committed_at!r} within "
        f"900s; it is {restorable!r}"
    )

    # --- A copy-on-write clone of the source, as of the latest restorable time.
    clone_cl_id = ctx.unique_name("sim2real-behav-cloneclus-")
    restored = _poll(
        lambda: _try_restore(
            rds, clone_cl_id, src_cl_id, sg_id, subnet_group,
        ),
        lambda ok: ok,
        timeout_s=900,
    )
    assert restored, (
        f"RestoreDBClusterToPointInTime of {src_cl_id} kept answering InvalidRestoreFault for 900s"
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, clone_cl_id, teardown))

    clone_inst_id = ctx.unique_name("sim2real-behav-clonewrt-")
    rds.create_db_instance(
        DBInstanceIdentifier=clone_inst_id,
        DBClusterIdentifier=clone_cl_id,
        Engine=engine,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, clone_inst_id, teardown))

    _wait_instance_available(rds, clone_inst_id)
    clone_cluster = _wait_cluster_available(rds, clone_cl_id)
    clone_endpoint, clone_port = ctx.endpoint_host(
        clone_cluster["Endpoint"], int(clone_cluster.get("Port") or 5432)
    )

    # --- The clone sees the source's rows, through its own independent storage.
    clone_conn = _connect_with_retry(clone_endpoint, clone_port, _DB)
    try:
        cloned_rows = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert cloned_rows == _SEED_ROWS, (
            f"the clone must see the source's committed rows at clone time; it holds "
            f"{cloned_rows!r}, expected {_SEED_ROWS!r}"
        )

        # --- A write on the clone is invisible on the source.
        _sql_rows(clone_conn, f"INSERT INTO {_TABLE} (id, val) VALUES (3, 'clone-only')")
        clone_rows = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert clone_rows == _SEED_ROWS + [(3, "clone-only")], (
            f"the clone-only write must be visible on the clone itself; it holds {clone_rows!r}"
        )
    finally:
        clone_conn.close()

    src_conn = _connect_with_retry(src_endpoint, src_port, _DB)
    try:
        # --- A write on the source is invisible on the clone.
        _sql_rows(src_conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'source-only')")
        src_rows = _sql_rows(src_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert src_rows == _SEED_ROWS + [(4, "source-only")], (
            f"the source-only write must be visible on the source itself; it holds {src_rows!r}"
        )
        leaked_to_source = _sql_rows(
            src_conn, f"SELECT id, val FROM {_TABLE} WHERE id = 3"
        )
        assert leaked_to_source == [], (
            f"the clone-only write must not reach the source; the source holds {leaked_to_source!r}"
        )
    finally:
        src_conn.close()

    clone_conn = _connect_with_retry(clone_endpoint, clone_port, _DB)
    try:
        leaked_to_clone = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} WHERE id = 4")
        assert leaked_to_clone == [], (
            f"the source-only write must not reach the clone; the clone holds {leaked_to_clone!r}"
        )
        final_clone_rows = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert final_clone_rows == _SEED_ROWS + [(3, "clone-only")], (
            f"the clone's own row set must be unchanged by the source's write; it holds "
            f"{final_clone_rows!r}"
        )
    finally:
        clone_conn.close()


def _try_restore(rds, clone_cl_id, src_cl_id, sg_id, subnet_group):
    """RestoreDBClusterToPointInTime to the latest restorable time; the source's continuous
    backup window opens shortly after it becomes available, so an early attempt is retried."""
    try:
        rds.restore_db_cluster_to_point_in_time(
            DBClusterIdentifier=clone_cl_id,
            SourceDBClusterIdentifier=src_cl_id,
            RestoreType="copy-on-write",
            UseLatestRestorableTime=True,
            VpcSecurityGroupIds=[sg_id],
            DBSubnetGroupName=subnet_group,
            ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
            DeletionProtection=False,
            Tags=_TAGS,
        )
        return True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "InvalidRestoreFault":
            return False
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
