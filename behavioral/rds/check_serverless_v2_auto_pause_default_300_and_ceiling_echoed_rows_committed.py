"""serverless-v2-auto-pause-default-300-and-ceiling-echoed-rows-committed."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-v2-auto-pause-default-300-and-ceiling-echoed-rows-committed"
GROUP = "aurora-serverless-v2"
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_auto_pause_cfg"
_SEED_ROWS = [(1, "seed-one"), (2, "seed-two")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "serverless-v2-auto-pause-default-300-and-ceiling-echoed-rows-committed"},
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
    try:
        found = rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1200):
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
    if "deadline" not in teardown:
        teardown["deadline"] = time.monotonic() + 1740.0
    return teardown["deadline"]


def _delete_when_released(delete, busy_codes, gone_codes, teardown, interval_s=2.0):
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
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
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
    import psycopg

    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_rows(conn, statement):
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _connect_with_retry(host, port, dbname, *, timeout_s=600, interval_s=2):
    """A fresh connection to *host*; a connection attempt is itself what resumes a paused
    instance, and a just-promoted or just-resumed endpoint refuses briefly."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except Exception as exc:  # noqa: BLE001 — endpoint not yet accepting, retried below
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no connection to {host}:{port} succeeded within {timeout_s}s; last {exc!r}"
                )
        time.sleep(interval_s)


def _wait_scaling(rds, cl_id, want, *, timeout_s=600):
    """Poll until the cluster is available and reports exactly *want* as its scaling config."""
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available"
        and c.get("ServerlessV2ScalingConfiguration") == want,
        timeout_s=timeout_s,
    )
    got = (cluster or {}).get("ServerlessV2ScalingConfiguration")
    assert got == want, (
        f"ServerlessV2ScalingConfiguration reads {got!r} (status "
        f"{(cluster or {}).get('Status')!r}); expected exactly {want!r}"
    )
    return cluster


_DEFAULT_AUTO_PAUSE_S = 300  # documented default when SecondsUntilAutoPause is omitted
_CEILING_AUTO_PAUSE_S = 86400  # documented ceiling of SecondsUntilAutoPause


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A MinCapacity-0 cluster created without SecondsUntilAutoPause reports the documented 300 s
    default; rows committed through the writer stay readable, and a modify to the 86400 s ceiling
    reads back exactly with MinCapacity and MaxCapacity unchanged.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ServerlessV2ScalingConfiguration.html
    """
    rds = ctx.client("rds")
    engine = "aurora-postgresql"
    version = _default_engine_version(rds, engine)

    teardown = {}
    sg_id = _open_sg(ctx, 5432, teardown)
    subnet_group = _network_db_subnet_group(ctx, rds, teardown)

    cl_id = ctx.unique_name("sim2real-behav-sv2clus-")
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id,
        Engine=engine,
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.0, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id, teardown))

    inst_id = ctx.unique_name("sim2real-behav-sv2wrt-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        DBClusterIdentifier=cl_id,
        Engine=engine,
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, teardown))

    _wait_instance_available(rds, inst_id)
    cluster = _wait_cluster_available(rds, cl_id)
    defaulted = {"MinCapacity": 0.0, "MaxCapacity": 1.0,
                 "SecondsUntilAutoPause": _DEFAULT_AUTO_PAUSE_S}
    assert cluster.get("ServerlessV2ScalingConfiguration") == defaulted, (
        f"an omitted SecondsUntilAutoPause must read back as the documented default: expected "
        f"exactly {defaulted!r}, got {cluster.get('ServerlessV2ScalingConfiguration')!r}"
    )
    endpoint, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster.get("Port") or 5432))

    conn = _connect_with_retry(endpoint, port, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'seed-one'), (2, 'seed-two')",
        )
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _SEED_ROWS, f"the seeded rows were not committed: {seeded!r}"
    finally:
        conn.close()

    rds.modify_db_cluster(
        DBClusterIdentifier=cl_id,
        ApplyImmediately=True,
        ServerlessV2ScalingConfiguration={"SecondsUntilAutoPause": _CEILING_AUTO_PAUSE_S},
    )
    _wait_scaling(rds, cl_id, {"MinCapacity": 0.0, "MaxCapacity": 1.0,
                               "SecondsUntilAutoPause": _CEILING_AUTO_PAUSE_S})

    # A fresh session reads the rows committed before the modify.
    conn = _connect_with_retry(endpoint, port, _DB, timeout_s=120)
    try:
        rows = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert rows == _SEED_ROWS, (
            f"a fresh session returns {rows!r}, expected the committed rows {_SEED_ROWS!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
