"""aurora-mysql-clone-copy-on-write-sees-source-rows-diverges-after."""
from __future__ import annotations

import secrets
import string
import time
from datetime import timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-clone-copy-on-write-sees-source-rows-diverges-after"
GROUP = "clone"
SERVICES = ["rds"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 3306
_TABLE = "sim2real_dp_clone"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


def _poll(fn, pred, *, timeout_s, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last saw {val!r}")
        time.sleep(interval_s)
        val = fn()
    return val


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(25))


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cl_id):
    try:
        found = rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


_RETRYABLE = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBClusterStateFault",
    "InvalidDBSubnetGroupStateFault", "InvalidDBParameterGroupState",
)


def _retrying_delete(undo, *not_found, timeout_s=900.0):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in not_found:
                return
            if code not in _RETRYABLE or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _delete_instance(rds, inst_id):
    _retrying_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True),
        "DBInstanceNotFound")
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800, interval_s=2)


def _delete_cluster(rds, cl_id):
    _retrying_delete(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault")
    _poll(lambda: _cluster(rds, cl_id), lambda c: c is None, timeout_s=600, interval_s=2)


def _small_class(rds, engine, version):
    for want in ("db.t4g.medium", "db.t3.medium"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.medium nor db.t3.medium is orderable for {engine} {version}")


def _default_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _network(ctx):
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora MySQL clone data plane",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
        "DBSubnetGroupNotFoundFault"))
    return group, sg_id


def _my_connect(host, port, password):
    import pymysql

    return pymysql.connect(host=host, port=int(port), user=_USER, password=password,
                           database=_DB, connect_timeout=30, autocommit=True)


def _my_connect_with_retry(host, port, password, *, budget_s=420):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _my_connect(host, port, password)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to {host}:{port} within {budget_s}s: {exc!r}"
                ) from exc
            time.sleep(2)


def _sql_rows(conn, statement):
    with conn.cursor() as cur:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


def _create_cluster_member(ctx, rds, *, cl_id, engine, klass):
    """A writer instance for ``cl_id``, teardown registered before the wait."""
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass=klass, PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    _poll(lambda: _instance(rds, inst_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    return inst_id


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """RestoreDBClusterToPointInTime with RestoreType copy-on-write clones an Aurora MySQL
    cluster: the clone sees the source's committed rows, and a write on either side afterward
    is invisible to the other.
    """
    rds = ctx.client("rds")
    engine = "aurora-mysql"
    version = _default_version(rds, engine)
    klass = _small_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    source_id = ctx.unique_name("sim2real-behav-src-")
    rds.create_db_cluster(
        DBClusterIdentifier=source_id, Engine=engine, EngineVersion=version,
        MasterUsername=_USER, MasterUserPassword=password, DatabaseName=_DB,
        VpcSecurityGroupIds=[sg_id], DBSubnetGroupName=subnet_group,
        # Aurora requires BackupRetentionPeriod >= 1; a clone also needs continuous backup to
        # cover the point it is restored to.
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, source_id))
    _create_cluster_member(ctx, rds, cl_id=source_id, engine=engine, klass=klass)

    source_cluster = _poll(lambda: _cluster(rds, source_id),
                           lambda c: c is not None and c.get("Status") == "available",
                           timeout_s=300)
    source_host, source_port = ctx.endpoint_host(
        source_cluster["Endpoint"], int(source_cluster.get("Port") or _PORT))

    conn = _my_connect_with_retry(source_host, source_port, password)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'source-row')")
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == [(1, "source-row")], f"the seed row must land on the source; got {seeded!r}"
        # The server's own clock after the seed commit, so no client clock skew enters the wait.
        reference = _sql_rows(conn, "SELECT UTC_TIMESTAMP(6)")[0][0].replace(tzinfo=timezone.utc)
    finally:
        conn.close()

    # Aurora's continuous-backup restorable time trails real time by a short, variable margin;
    # wait for it to cover the seed insert before cloning to that point.
    source_cluster = _poll(
        lambda: _cluster(rds, source_id),
        lambda c: c is not None and c.get("LatestRestorableTime") is not None
        and c["LatestRestorableTime"] >= reference,
        timeout_s=900, interval_s=2,
    )

    clone_id = ctx.unique_name("sim2real-behav-cln-")
    rds.restore_db_cluster_to_point_in_time(
        DBClusterIdentifier=clone_id, SourceDBClusterIdentifier=source_id,
        RestoreType="copy-on-write", UseLatestRestorableTime=True,
        VpcSecurityGroupIds=[sg_id], DBSubnetGroupName=subnet_group,
        DeletionProtection=False, Tags=_TAGS,
    )
    # Registered right after the restore call and before any instance exists on the clone.
    ctx.on_cleanup(lambda: _delete_cluster(rds, clone_id))
    clone_cluster = _poll(lambda: _cluster(rds, clone_id),
                          lambda c: c is not None and c.get("Status") == "available",
                          timeout_s=600)
    assert clone_cluster.get("ClusterCreateTime") is not None, (
        "a cloned cluster must report its own ClusterCreateTime"
    )
    _create_cluster_member(ctx, rds, cl_id=clone_id, engine=engine, klass=klass)

    clone_cluster = _poll(lambda: _cluster(rds, clone_id),
                          lambda c: c is not None and c.get("Status") == "available",
                          timeout_s=300)
    clone_host, clone_port = ctx.endpoint_host(
        clone_cluster["Endpoint"], int(clone_cluster.get("Port") or _PORT))

    clone_conn = _my_connect_with_retry(clone_host, clone_port, password)
    try:
        cloned_rows = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert cloned_rows == [(1, "source-row")], (
            f"a copy-on-write clone must see the source's committed rows; got {cloned_rows!r}"
        )

        _sql_rows(clone_conn, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'clone-after-clone')")
        on_clone = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert on_clone == [(1, "source-row"), (2, "clone-after-clone")], (
            f"the clone must hold its own post-clone write; got {on_clone!r}"
        )

        source_conn = _my_connect_with_retry(source_host, source_port, password)
        try:
            _sql_rows(source_conn,
                     f"INSERT INTO {_TABLE} (id, val) VALUES (3, 'source-after-clone')")
            on_source = _sql_rows(source_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
            assert on_source == [(1, "source-row"), (3, "source-after-clone")], (
                f"a write on the source after cloning must not carry the clone's own write; "
                f"got {on_source!r}"
            )
        finally:
            source_conn.close()

        # The source's post-clone write must stay invisible to the clone.
        on_clone_after = _sql_rows(clone_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert on_clone_after == [(1, "source-row"), (2, "clone-after-clone")], (
            f"a write made on the source after cloning must be invisible on the clone; "
            f"got {on_clone_after!r}"
        )
    finally:
        clone_conn.close()

    # And the clone's post-clone write must stay invisible to the source.
    source_conn = _my_connect_with_retry(source_host, source_port, password)
    try:
        on_source_final = _sql_rows(source_conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert on_source_final == [(1, "source-row"), (3, "source-after-clone")], (
            f"a write made on the clone must be invisible on the source; got {on_source_final!r}"
        )
    finally:
        source_conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
