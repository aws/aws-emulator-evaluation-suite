"""snapshot-restore-different-class-and-port."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "snapshot-restore-different-class-and-port"
GROUP = "snapshots"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_TABLE = "sim2real_dp_classport"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "snapshot-restore-different-class-and-port"},
]
_SRC_PORT = 5432
_DST_PORT = 5433


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(20))


def _poll(fn, pred, *, timeout_s, interval_s=2):
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s; last={val!r}")
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _snapshot(rds, snap_id):
    try:
        return rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBSnapshotNotFound":
            return None
        raise


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get("DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _orderable_classes(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    return classes


def _two_small_classes(rds, engine, version):
    """Two distinct small orderable classes: (source, restore-target)."""
    offered = _orderable_classes(rds, engine, version)
    priority = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small", "db.t4g.medium", "db.t3.medium")
    picked = [c for c in priority if c in offered]
    assert len(picked) >= 2, (
        f"need two distinct small orderable classes for {engine} {version}; offered {sorted(offered)!r}"
    )
    return picked[0], picked[1]


def _open_sg(ctx, port):
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _subnet_group(ctx, rds):
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, name))
    return name


def _delete_subnet_group(rds, name, *, timeout_s=900):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code not in ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState") or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _delete_instance(rds, inst_id):
    try:
        rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBInstanceNotFound":
            raise
        return
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800, interval_s=2)


def _delete_snapshot(rds, snap_id):
    try:
        rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBSnapshotNotFound":
            raise
        return
    _poll(lambda: _snapshot(rds, snap_id), lambda s: s is None, timeout_s=600, interval_s=2)


def _sql_connect(host, port, password):
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=password, dbname=_DB,
        connect_timeout=30, cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_connect_with_retry(host, port, password, *, budget_s=420):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, password)
        except RequiredToolMissing:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection at {host}:{port} within {budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _rows(conn, sql):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return [] if cur.description is None else list(cur.fetchall())
    finally:
        cur.close()


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RestoreDBInstanceFromDBSnapshot into a different DBInstanceClass and a different Port
    publishes the new port and holds exactly the snapshotted rows, read over SQL."""
    rds = ctx.client("rds")
    engine = "postgres"
    password = _password()

    version = _default_engine_version(rds, engine)
    src_class, dst_class = _two_small_classes(rds, engine, version)
    assert src_class != dst_class, f"source and restore-target classes must differ, got {src_class!r} twice"

    sg_id = _open_sg(ctx, _SRC_PORT)
    subnet_group = _subnet_group(ctx, rds)

    src_id = ctx.unique_name("sim2real-behav-cpsrc-")
    rds.create_db_instance(
        DBInstanceIdentifier=src_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=src_class,
        AllocatedStorage=20,
        StorageType="gp3",
        MasterUsername=_USER,
        MasterUserPassword=password,
        DBName=_DB,
        Port=_SRC_PORT,
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        DeletionProtection=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))
    src = _poll(
        lambda: _instance(rds, src_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800, interval_s=2,
    )
    assert src["DBInstanceClass"] == src_class, f"source instance class drifted to {src['DBInstanceClass']!r}"
    src_host, src_port = ctx.endpoint_host(src["Endpoint"]["Address"], int(src["Endpoint"]["Port"]))

    conn = _sql_connect_with_retry(src_host, src_port, password)
    try:
        _rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')")
        written = [tuple(r) for r in _rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert written == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            f"source database did not accept the rows it was given: {written!r}"
        )
    finally:
        conn.close()

    snap_id = ctx.unique_name("sim2real-behav-cpsnap-")
    rds.create_db_snapshot(DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=src_id, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_snapshot(rds, snap_id))
    snap = _poll(
        lambda: _snapshot(rds, snap_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=1200, interval_s=2,
    )
    assert snap["Status"] == "available", f"snapshot {snap_id} never became available: {snap!r}"

    # Diverge the source after the snapshot so the restore cannot be a live alias of it.
    conn = _sql_connect_with_retry(src_host, src_port, password)
    try:
        _rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'post-snapshot')")
    finally:
        conn.close()

    dst_id = ctx.unique_name("sim2real-behav-cpdst-")
    rds.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=dst_id,
        DBSnapshotIdentifier=snap_id,
        DBInstanceClass=dst_class,
        Port=_DST_PORT,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, dst_id))
    dst = _poll(
        lambda: _instance(rds, dst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800, interval_s=2,
    )
    assert dst["DBInstanceClass"] == dst_class, (
        f"restore must land on the requested class {dst_class!r}, got {dst['DBInstanceClass']!r}"
    )
    assert int(dst["Endpoint"]["Port"]) == _DST_PORT, (
        f"restore must publish the requested port {_DST_PORT}, got {dst['Endpoint']['Port']!r}"
    )
    assert int(dst["Endpoint"]["Port"]) != int(src["Endpoint"]["Port"]), (
        f"restore must publish a port other than the source's {src['Endpoint']['Port']!r}; "
        f"both are {dst['Endpoint']['Port']!r}"
    )
    assert (dst["Endpoint"]["Address"], dst["Endpoint"]["Port"]) != (src["Endpoint"]["Address"], src["Endpoint"]["Port"]), (
        "the restored instance must have its own endpoint, not the source's"
    )

    # Open a security group ingress for the new port before dialling it.
    ec2 = ctx.client("ec2")
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_DST_PORT)])

    dst_host, dst_port = ctx.endpoint_host(dst["Endpoint"]["Address"], int(dst["Endpoint"]["Port"]))
    conn = _sql_connect_with_retry(dst_host, dst_port, password)
    try:
        rows = [tuple(r) for r in _rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            "the restored instance, on a different class and port, must hold exactly the rows "
            f"committed BEFORE the snapshot and not the post-snapshot row; got {rows!r}"
        )
    finally:
        conn.close()

    # The source, still on its own class and port, is untouched by the restore.
    conn = _sql_connect_with_retry(src_host, src_port, password)
    try:
        rows = [tuple(r) for r in _rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma"), (4, "post-snapshot")], (
            f"restoring from the snapshot must not modify the source database; it now holds {rows!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
