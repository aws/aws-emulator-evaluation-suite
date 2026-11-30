"""aurora-mysql-backtrack-removes-rows-after-time-keeps-before."""
from __future__ import annotations

import secrets
import string
import time
from datetime import timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-backtrack-removes-rows-after-time-keeps-before"
GROUP = "backtrack"
SERVICES = ["rds"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 3306
_TABLE = "sim2real_dp_backtrack"
_BACKTRACK_WINDOW_S = 86400  # 24h, inside the engine's 72h ceiling
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


def _poll(fn, pred, *, timeout_s, interval_s=2.0):
    """Poll fn() until pred(value); raises at the deadline naming the last value seen."""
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
        Description="sim2real Aurora MySQL backtrack data plane",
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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """BacktrackDBCluster on an Aurora MySQL cluster created with a BacktrackWindow rewinds the
    cluster to a recorded time: rows inserted after it are gone, rows inserted before it survive.
    """
    rds = ctx.client("rds")
    engine = "aurora-mysql"
    version = _default_version(rds, engine)
    klass = _small_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    cl_id = ctx.unique_name("sim2real-behav-clus-")
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id, Engine=engine, EngineVersion=version,
        MasterUsername=_USER, MasterUserPassword=password, DatabaseName=_DB,
        VpcSecurityGroupIds=[sg_id], DBSubnetGroupName=subnet_group,
        # Aurora requires BackupRetentionPeriod >= 1; it never accepts 0 (unlike an RDS instance).
        BackupRetentionPeriod=1, BacktrackWindow=_BACKTRACK_WINDOW_S,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass=klass, PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    _poll(lambda: _instance(rds, inst_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    cluster = _poll(lambda: _cluster(rds, cl_id),
                    lambda c: c is not None and c.get("Status") == "available", timeout_s=300)
    assert cluster.get("BacktrackWindow") == _BACKTRACK_WINDOW_S, (
        f"the cluster must carry the BacktrackWindow it was created with; got "
        f"{cluster.get('BacktrackWindow')!r}"
    )
    host, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster.get("Port") or _PORT))

    conn = _my_connect_with_retry(host, port, password)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'before-backtrack')")
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == [(1, "before-backtrack")], f"the seed row must land; got {seeded!r}"

        # Poll the server's own clock to a margin past the seed insert, so the backtrack target
        # picked below falls, with margin, strictly between the two inserts' commit times.
        before_mark = _sql_rows(conn, "SELECT UTC_TIMESTAMP(6)")[0][0]
        backtrack_to = _poll(
            lambda: _sql_rows(conn, "SELECT UTC_TIMESTAMP(6)")[0][0],
            lambda t: (t - before_mark).total_seconds() >= 1.0,
            timeout_s=30, interval_s=0.2,
        ).replace(tzinfo=timezone.utc)
        _poll(
            lambda: _sql_rows(conn, "SELECT UTC_TIMESTAMP(6)")[0][0],
            lambda t: (t - before_mark).total_seconds() >= 2.0,
            timeout_s=30, interval_s=0.2,
        )

        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'after-backtrack')")
        both = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert both == [(1, "before-backtrack"), (2, "after-backtrack")], (
            f"both rows must be present before backtracking; got {both!r}"
        )
    finally:
        conn.close()

    rds.backtrack_db_cluster(DBClusterIdentifier=cl_id, BacktrackTo=backtrack_to, Force=True)
    _poll(lambda: _cluster(rds, cl_id),
          lambda c: c is not None and c.get("Status") == "available", timeout_s=900)

    def _rows_after_backtrack():
        """A fresh connection and read, tolerating the session drop a backtrack still mid-apply
        can cause even once the cluster itself reports 'available'."""
        import pymysql

        try:
            c = _my_connect_with_retry(host, port, password, budget_s=60)
        except AssertionError:
            return None
        try:
            return _sql_rows(c, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        except pymysql.err.OperationalError:
            return None
        finally:
            c.close()

    # The row inserted after the target time is gone; the one inserted before it survives.
    _poll(_rows_after_backtrack, lambda r: r == [(1, "before-backtrack")],
          timeout_s=600, interval_s=2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
