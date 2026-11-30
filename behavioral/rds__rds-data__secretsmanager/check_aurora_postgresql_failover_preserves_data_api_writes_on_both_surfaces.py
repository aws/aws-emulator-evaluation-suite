"""aurora-postgresql-failover-preserves-data-api-writes-on-both-surfaces."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-failover-preserves-data-api-writes-on-both-surfaces"
GROUP = "high-availability"
SERVICES = ["rds", "rds-data", "secretsmanager"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 5432
_TABLE = "sim2real_dapi_failover"
_ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


def _poll(fn, pred, *, timeout_s, interval_s=10.0):
    """Poll fn() until pred(value); raises at the deadline naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last saw {val!r}")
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
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800, interval_s=10)


def _delete_cluster(rds, cl_id):
    _retrying_delete(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault")
    _poll(lambda: _cluster(rds, cl_id), lambda c: c is None, timeout_s=600, interval_s=10)


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _network(ctx):
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora PostgreSQL Data API and native failover",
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


def _wait_data_api_ready(ctx, resource_arn, secret_arn, timeout_s=600):
    """A trivial ExecuteStatement until the Data API accepts one; only start-up codes retry."""
    data = ctx.client("rds-data")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            data.execute_statement(
                resourceArn=resource_arn, secretArn=secret_arn, database=_DB, sql="SELECT 1",
            )
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code not in (
                "DatabaseResumingException", "HttpEndpointNotEnabledException",
                "DatabaseNotFoundException", "ServiceUnavailableError",
                "DatabaseUnavailableException",
            ) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _sql(ctx, resource_arn, secret_arn, sql, *, params=None):
    """One Data API ExecuteStatement against the cluster's database."""
    req = {"resourceArn": resource_arn, "secretArn": secret_arn, "database": _DB, "sql": sql}
    if params:
        req["parameters"] = params
    return ctx.client("rds-data").execute_statement(**req)


def _field_value(field):
    for key in ("stringValue", "longValue", "doubleValue", "booleanValue", "blobValue"):
        if key in field:
            return field[key]
    if field.get("isNull"):
        return None
    raise AssertionError(f"unrecognized Data API field shape: {field!r}")


def _data_api_rows(ctx, resource_arn, secret_arn, sql):
    """The rows of a Data API SELECT as plain python tuples, or None on a transient failure."""
    try:
        records = _sql(ctx, resource_arn, secret_arn, sql)["records"]
    except ClientError:
        return None
    return [tuple(_field_value(f) for f in rec) for rec in records]


def _pg_connect(host, port, password):
    import psycopg

    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=password, dbname=_DB,
        connect_timeout=20, cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _native_rows(conn, statement):
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _connect_writer(host, port, password, *, timeout_s=600, interval_s=10.0):
    """A native connection to *host* that lands on a node reporting pg_is_in_recovery() = FALSE.

    The node a cluster endpoint reaches is fixed when the connection resolves its DNS name, and
    after a failover that record is repointed at the promoted member, so each attempt opens a new
    connection. A window that never yields a writer is an AssertionError.
    """
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        candidate = None
        try:
            candidate = _pg_connect(host, port, password)
            in_recovery = _native_rows(candidate, "SELECT pg_is_in_recovery()")
            if in_recovery == [(False,)]:
                return candidate
            last = f"pg_is_in_recovery() = {in_recovery!r}"
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint repointing, retried below
            last = repr(exc)
        if candidate is not None:
            candidate.close()
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no connection to {host}:{port} landed on a writable node within {timeout_s}s; "
                f"the last attempt saw {last}"
            )
        time.sleep(interval_s)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """After FailoverDBCluster on a two-member Aurora PostgreSQL cluster, DescribeDBClusters
    reports the other instance as the writer, and every row the Data API committed before the
    failover is still readable through the Data API and a native session on the new writer.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Managing.FaultTolerance.html
    """
    rds = ctx.client("rds")
    engine = "aurora-postgresql"
    version = _default_engine_version(rds, engine)
    subnet_group, sg_id = _network(ctx)

    cl_id = ctx.unique_name("sim2real-behav-clus-")
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id, Engine=engine, EngineVersion=version,
        MasterUsername=_USER, ManageMasterUserPassword=True, DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        BackupRetentionPeriod=1, VpcSecurityGroupIds=[sg_id], DBSubnetGroupName=subnet_group,
        EnableHttpEndpoint=True, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

    member_a = ctx.unique_name("sim2real-behav-wrtr-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_a, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, member_a))

    member_b = ctx.unique_name("sim2real-behav-rdr-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_b, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, member_b))

    _poll(lambda: _instance(rds, member_a),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=1500)
    _poll(lambda: _instance(rds, member_b),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=1500)
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available"
        and len(c.get("DBClusterMembers") or []) == 2
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=600,
    )
    assert cluster.get("HttpEndpointEnabled") is True, (
        f"a cluster created with EnableHttpEndpoint must report HttpEndpointEnabled=True; got "
        f"{cluster.get('HttpEndpointEnabled')!r}"
    )
    resource_arn = cluster["DBClusterArn"]
    secret_arn = cluster["MasterUserSecret"]["SecretArn"]
    secret = json.loads(ctx.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"])
    assert secret["username"] == _USER, (
        f"the managed admin secret must hold the admin user {_USER!r}; it holds {secret['username']!r}"
    )
    password = secret["password"]
    host, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster.get("Port") or _PORT))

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

    _wait_data_api_ready(ctx, resource_arn, secret_arn)
    _sql(ctx, resource_arn, secret_arn,
         f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
    for row_id, val in _ROWS:
        resp = _sql(
            ctx, resource_arn, secret_arn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (:id, :val)",
            params=[
                {"name": "id", "value": {"longValue": row_id}},
                {"name": "val", "value": {"stringValue": val}},
            ],
        )
        assert resp["numberOfRecordsUpdated"] == 1, (
            f"a single-row INSERT through the Data API must report 1 record updated; got {resp!r}"
        )
    seeded = _data_api_rows(ctx, resource_arn, secret_arn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
    assert seeded == _ROWS, (
        f"the rows that must survive the failover were not committed through the Data API first: "
        f"{seeded!r}"
    )

    rds.failover_db_cluster(DBClusterIdentifier=cl_id, TargetDBInstanceIdentifier=target)
    after = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available" and any(
            m.get("IsClusterWriter") and m["DBInstanceIdentifier"] != writer_before
            for m in c.get("DBClusterMembers") or []
        ),
        timeout_s=600, interval_s=10,
    )
    assert after is not None, f"cluster {cl_id} disappeared during the failover"
    members_after = {m["DBInstanceIdentifier"]: m for m in after.get("DBClusterMembers") or []}
    writers_after = sorted(i for i, m in members_after.items() if m.get("IsClusterWriter"))
    assert len(writers_after) == 1, (
        f"exactly one member must be IsClusterWriter after the failover; got {writers_after!r}"
    )
    writer_after = writers_after[0]
    assert writer_after == target, (
        f"DescribeDBClusters must report the other instance ({target!r}) as writer after "
        f"FailoverDBCluster targeted it; it reports {writer_after!r}"
    )
    assert members_after[writer_before].get("IsClusterWriter") is False, (
        f"the demoted member {writer_before!r} still reports IsClusterWriter true"
    )

    _poll(lambda: _instance(rds, member_a),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=600)
    _poll(lambda: _instance(rds, member_b),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=600)

    # --- Both surfaces must read every row the Data API committed before the failover.
    via_data_api = _poll(
        lambda: _data_api_rows(ctx, resource_arn, secret_arn,
                               f"SELECT id, val FROM {_TABLE} ORDER BY id"),
        lambda r: r == _ROWS, timeout_s=300, interval_s=5.0,
    )
    assert via_data_api == _ROWS, (
        f"the Data API on the promoted writer must read every pre-failover row; got {via_data_api!r}"
    )

    native = _connect_writer(host, port, password, timeout_s=600)
    try:
        via_native = _native_rows(native, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert via_native == _ROWS, (
            f"a native session on the promoted writer must read every pre-failover row; got "
            f"{via_native!r}"
        )
    finally:
        native.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
