"""aurora-mysql-backtrack-removes-a-later-data-api-write-from-both-surfaces."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-backtrack-removes-a-later-data-api-write-from-both-surfaces"
GROUP = "backtrack"
SERVICES = ["rds", "rds-data", "secretsmanager"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 3306
_TABLE = "sim2real_dapi_backtrack"
_BACKTRACK_WINDOW_S = 86400  # 24h, inside the engine's 72h ceiling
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
        Description="sim2real Aurora MySQL Data API and native backtrack",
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


def _data_api_rows(ctx, resource_arn, secret_arn, sql):
    """The rows of a Data API SELECT as plain python tuples."""
    records = _sql(ctx, resource_arn, secret_arn, sql)["records"]
    return [tuple(_field_value(f) for f in rec) for rec in records]


def _field_value(field):
    for key in ("stringValue", "longValue", "doubleValue", "booleanValue", "blobValue"):
        if key in field:
            return field[key]
    if field.get("isNull"):
        return None
    raise AssertionError(f"unrecognized Data API field shape: {field!r}")


def _data_api_clock(ctx, resource_arn, secret_arn):
    """The engine's own UTC clock, read through the Data API, as a timezone-aware datetime."""
    raw = _data_api_rows(ctx, resource_arn, secret_arn, "SELECT UTC_TIMESTAMP(6)")[0][0]
    return datetime.strptime(raw, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)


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


def _native_rows(conn, statement):
    with conn.cursor() as cur:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """A row the Data API inserts into an Aurora MySQL cluster after a recorded time is gone from
    both the Data API and a native session once BacktrackDBCluster rewinds to that time; a row
    inserted before it survives on both surfaces.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Managing.Backtrack.Performing0.html
    """
    rds = ctx.client("rds")
    engine = "aurora-mysql"
    version = _default_engine_version(rds, engine)
    subnet_group, sg_id = _network(ctx)

    cl_id = ctx.unique_name("sim2real-behav-clus-")
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id, Engine=engine, EngineVersion=version,
        MasterUsername=_USER, ManageMasterUserPassword=True, DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        VpcSecurityGroupIds=[sg_id], DBSubnetGroupName=subnet_group,
        BackupRetentionPeriod=1, BacktrackWindow=_BACKTRACK_WINDOW_S,
        EnableHttpEndpoint=True, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, DBClusterIdentifier=cl_id, Engine=engine,
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    _poll(lambda: _instance(rds, inst_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=300,
    )
    assert cluster.get("BacktrackWindow") == _BACKTRACK_WINDOW_S, (
        f"the cluster must carry the BacktrackWindow it was created with; got "
        f"{cluster.get('BacktrackWindow')!r}"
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

    _wait_data_api_ready(ctx, resource_arn, secret_arn)

    _sql(ctx, resource_arn, secret_arn,
         f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)")
    ins_before = _sql(ctx, resource_arn, secret_arn,
                       f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'before-backtrack')")
    assert ins_before["numberOfRecordsUpdated"] == 1, (
        f"the seed INSERT through the Data API must report 1 record updated; got {ins_before!r}"
    )
    seeded = _data_api_rows(ctx, resource_arn, secret_arn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
    assert seeded == [(1, "before-backtrack")], f"the seed row must land; got {seeded!r}"

    # Poll the engine's own clock, through the Data API, to a margin past the seed insert, so the
    # backtrack target picked below falls, with margin, strictly between the two inserts.
    before_mark = _data_api_clock(ctx, resource_arn, secret_arn)
    backtrack_to = _poll(
        lambda: _data_api_clock(ctx, resource_arn, secret_arn),
        lambda t: (t - before_mark).total_seconds() >= 1.0,
        timeout_s=30, interval_s=0.5,
    )
    _poll(
        lambda: _data_api_clock(ctx, resource_arn, secret_arn),
        lambda t: (t - before_mark).total_seconds() >= 2.0,
        timeout_s=30, interval_s=0.5,
    )

    ins_after = _sql(ctx, resource_arn, secret_arn,
                      f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'after-backtrack')")
    assert ins_after["numberOfRecordsUpdated"] == 1, (
        f"the second INSERT through the Data API must report 1 record updated; got {ins_after!r}"
    )
    both = _data_api_rows(ctx, resource_arn, secret_arn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
    assert both == [(1, "before-backtrack"), (2, "after-backtrack")], (
        f"both rows must be present before backtracking; got {both!r}"
    )

    requested = rds.backtrack_db_cluster(DBClusterIdentifier=cl_id, BacktrackTo=backtrack_to, Force=True)
    backtrack = _poll(
        lambda: rds.describe_db_cluster_backtracks(
            DBClusterIdentifier=cl_id, BacktrackIdentifier=requested["BacktrackIdentifier"],
        )["DBClusterBacktracks"][0],
        lambda b: b.get("Status") in ("COMPLETED", "FAILED"),
        timeout_s=900, interval_s=10,
    )
    assert backtrack["Status"] == "COMPLETED", f"the backtrack must complete; got {backtrack!r}"
    # DescribeDBClusterBacktracks reports BacktrackTo truncated to the second.
    assert backtrack["BacktrackTo"] == requested["BacktrackTo"].replace(microsecond=0), (
        f"DescribeDBClusterBacktracks must report the BacktrackTo BacktrackDBCluster accepted, "
        f"{requested['BacktrackTo']!r}; got {backtrack['BacktrackTo']!r}"
    )
    # BacktrackTo may be truncated to the second, which still falls after the seed insert.
    assert before_mark < backtrack["BacktrackTo"] <= backtrack_to, (
        f"BacktrackTo {backtrack['BacktrackTo']!r} must fall between the seed insert "
        f"(before {before_mark!r}) and the requested time {backtrack_to!r}"
    )

    want = [(1, "before-backtrack")]

    def _data_api_rows_after():
        try:
            return _data_api_rows(ctx, resource_arn, secret_arn,
                                  f"SELECT id, val FROM {_TABLE} ORDER BY id")
        except ClientError:
            return None

    _poll(_data_api_rows_after, lambda r: r == want, timeout_s=600, interval_s=5.0)

    def _native_rows_after():
        """A fresh connection and read, tolerating the session drop a backtrack still mid-apply
        can cause even once the cluster itself reports 'available'."""
        try:
            conn = _my_connect_with_retry(host, port, password, budget_s=60)
        except AssertionError:
            return None
        try:
            return _native_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        except Exception:  # noqa: BLE001 — a mid-apply disconnect, retried below
            return None
        finally:
            conn.close()

    _poll(_native_rows_after, lambda r: r == want, timeout_s=600, interval_s=5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
