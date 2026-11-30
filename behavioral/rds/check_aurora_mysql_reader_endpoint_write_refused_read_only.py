"""aurora-mysql-reader-endpoint-write-refused-read-only."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-reader-endpoint-write-refused-read-only"
GROUP = "cluster-lifecycle"
SERVICES = ["rds"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 3306
_TABLE = "sim2real_dp_aurora_mysql"
# An Aurora MySQL reader refuses a write through its storage engine's own read-only mode
# (ER_INNODB_READ_ONLY), not through the --read-only server option (ER_OPTION_PREVENTS_STATEMENT,
# 1290) that a plain RDS MySQL read replica uses.
_ER_INNODB_READ_ONLY = 1836
_ER_INNODB_READ_ONLY_MESSAGE = "Running in read-only mode"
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
    """A fresh random admin password per run; letters and digits only (RDS refuses / @ \" space)."""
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


def _retrying_delete(undo, *not_found, timeout_s=900.0):
    """``undo()`` until it succeeds or answers a not-found code; a resource still busy with a
    dependent is retried to the deadline, any other error raises (a failed delete raises)."""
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


_RETRYABLE = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBClusterStateFault",
    "InvalidDBSubnetGroupStateFault", "InvalidDBParameterGroupState",
)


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
    """The smallest orderable class for this engine version (Aurora offers no micro class)."""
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
    """A security group admitting only the in-VPC runner on 3306 and a DB subnet group over the
    run's shared network's private subnets; the check never modifies the shared network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora MySQL data plane",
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
    """``_my_connect`` retried while a just-available endpoint still refuses connections."""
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


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """An Aurora MySQL cluster's reader endpoint serves the writer's committed row from a
    replica reporting @@innodb_read_only = 1, and refuses an INSERT with errno 1836
    ("Running in read-only mode"), leaving the row absent on both the reader and the writer.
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
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
    )
    # Registered FIRST -> torn down LAST, after both members are gone.
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

    writer_id = ctx.unique_name("sim2real-behav-wrtr-")
    rds.create_db_instance(
        DBInstanceIdentifier=writer_id, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass=klass, PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, writer_id))

    reader_id = ctx.unique_name("sim2real-behav-rdr-")
    rds.create_db_instance(
        DBInstanceIdentifier=reader_id, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass=klass, PubliclyAccessible=False,
        # Highest promotion tier, so this member never becomes the writer under failover.
        PromotionTier=15, Tags=_TAGS,
    )
    # Registered LAST -> torn down FIRST, before the writer and the cluster.
    ctx.on_cleanup(lambda: _delete_instance(rds, reader_id))

    _poll(lambda: _instance(rds, writer_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    _poll(lambda: _instance(rds, reader_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available" and c.get("ReaderEndpoint"),
        timeout_s=900,
    )
    writer_ep, reader_ep = cluster["Endpoint"], cluster["ReaderEndpoint"]
    port = cluster.get("Port") or _PORT
    writer_host, writer_port = ctx.endpoint_host(writer_ep, int(port))
    reader_host, reader_port = ctx.endpoint_host(reader_ep, int(port))

    conn = _my_connect_with_retry(writer_host, writer_port, password)
    try:
        ro = _sql_rows(conn, "SELECT @@innodb_read_only")
        assert ro == [(0,)], f"the writer must be writable (@@innodb_read_only 0); got {ro!r}"
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'writer-endpoint')")
        got = _sql_rows(conn, f"SELECT val FROM {_TABLE}")
        assert got == [("writer-endpoint",)], (
            f"the row just written through the writer endpoint must read back there; got {got!r}"
        )
    finally:
        conn.close()

    # The ReaderEndpoint's DNS can keep resolving to the writer for a while after the replica
    # is available; each attempt opens a fresh connection, since the node is chosen per connect.
    def _connect_reader_replica(*, timeout_s=1500, interval_s=2):
        deadline = time.monotonic() + timeout_s
        last = None
        while True:
            candidate = _my_connect_with_retry(reader_host, reader_port, password)
            last = _sql_rows(candidate, "SELECT @@aurora_server_id")[0][0]
            if last == reader_id:
                return candidate
            candidate.close()
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"ReaderEndpoint must route to the reader member {reader_id!r}; every "
                    f"connection opened to {reader_ep} over {timeout_s}s reported "
                    f"@@aurora_server_id {last!r} — the reader endpoint is pointing elsewhere"
                )
            time.sleep(interval_s)

    conn = _connect_reader_replica()
    try:
        ro = _sql_rows(conn, "SELECT @@innodb_read_only")
        assert ro == [(1,)], (
            f"the reader member {reader_id!r} must be read-only (@@innodb_read_only 1); got {ro!r}"
        )
        # A row committed on the writer becomes visible on the replica (one shared volume).
        _poll(
            lambda: _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id"),
            lambda r: r == [(1, "writer-endpoint")],
            timeout_s=600,
        )

        import pymysql

        refusal = None
        try:
            _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'reader-endpoint')")
        except pymysql.err.MySQLError as exc:
            refusal = exc
        assert refusal is not None, (
            "an INSERT through the Aurora MySQL ReaderEndpoint was ACCEPTED; the reader endpoint "
            "must route to a read-only replica"
        )
        errno = refusal.args[0]
        message = str(refusal.args[1]) if len(refusal.args) > 1 else ""
        assert errno == _ER_INNODB_READ_ONLY, (
            f"the reader must refuse the write with MySQL errno {_ER_INNODB_READ_ONLY}; "
            f"got {errno!r}: {message!r}"
        )
        assert message == _ER_INNODB_READ_ONLY_MESSAGE, (
            f"unexpected refusal message: {message!r} (expected {_ER_INNODB_READ_ONLY_MESSAGE!r})"
        )
        rows = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert rows == [(1, "writer-endpoint")], (
            f"the refused write must not have landed on the replica; got {rows!r}"
        )
    finally:
        conn.close()

    conn = _my_connect_with_retry(writer_host, writer_port, password)
    try:
        count = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")[0][0]
        assert count == 1, (
            f"the write refused by the reader endpoint must not have landed on the writer "
            f"either; the cluster holds {count} row(s)"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
