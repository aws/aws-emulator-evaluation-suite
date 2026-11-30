"""aurora-mysql-custom-reader-endpoint-routes-to-static-member."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-custom-reader-endpoint-routes-to-static-member"
GROUP = "cluster-endpoint"
SERVICES = ["rds"]

_DB = "sim2real"
_USER = "sim2real"
_PORT = 3306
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


def _endpoint(rds, ep_id):
    eps = rds.describe_db_cluster_endpoints(DBClusterEndpointIdentifier=ep_id)["DBClusterEndpoints"]
    return eps[0] if eps else None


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


def _delete_endpoint(rds, ep_id):
    _retrying_delete(
        lambda: rds.delete_db_cluster_endpoint(DBClusterEndpointIdentifier=ep_id),
        "DBClusterEndpointNotFoundFault")
    _poll(lambda: _endpoint(rds, ep_id), lambda e: e is None, timeout_s=300, interval_s=2)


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
        Description="sim2real Aurora MySQL custom-endpoint data plane",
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """A custom cluster endpoint of type READER with one explicit StaticMembers entry always
    routes a SQL session to that member, by @@aurora_server_id, across repeated connections.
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
        DBInstanceClass=klass, PubliclyAccessible=False, PromotionTier=15, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, reader_id))

    _poll(lambda: _instance(rds, writer_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)
    _poll(lambda: _instance(rds, reader_id),
          lambda i: i is not None and i.get("DBInstanceStatus") == "available", timeout_s=2100)

    ep_id = ctx.unique_name("sim2real-behav-ep-")
    rds.create_db_cluster_endpoint(
        DBClusterIdentifier=cl_id, DBClusterEndpointIdentifier=ep_id, EndpointType="READER",
        StaticMembers=[reader_id], Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_endpoint(rds, ep_id))

    endpoint = _poll(lambda: _endpoint(rds, ep_id),
                     lambda e: e is not None and e.get("Status") == "available", timeout_s=300)
    assert endpoint["StaticMembers"] == [reader_id], (
        f"the custom endpoint must keep its one declared StaticMembers entry; got "
        f"{endpoint['StaticMembers']!r}"
    )
    assert endpoint["CustomEndpointType"] == "READER", (
        f"expected CustomEndpointType READER, got {endpoint['CustomEndpointType']!r}"
    )
    host, port = ctx.endpoint_host(endpoint["Endpoint"], int(endpoint.get("Port") or _PORT))

    # A just-created custom endpoint's DNS can take a while to converge to its StaticMembers
    # routing; each attempt opens a fresh connection, since the node is chosen per connect.
    def _connect_static_member(*, timeout_s=1500, interval_s=2):
        deadline = time.monotonic() + timeout_s
        last = None
        while True:
            candidate = _my_connect_with_retry(host, port, password)
            last = _sql_rows(candidate, "SELECT @@aurora_server_id")[0][0]
            if last == reader_id:
                return candidate
            candidate.close()
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"the custom READER endpoint with StaticMembers=[{reader_id!r}] must route "
                    f"to that member; every connection opened over {timeout_s}s reported "
                    f"@@aurora_server_id {last!r}"
                )
            time.sleep(interval_s)

    _connect_static_member().close()
    # Once converged, every fresh session through the endpoint lands on the static member.
    for attempt in range(5):
        conn = _my_connect_with_retry(host, port, password)
        try:
            server_id = _sql_rows(conn, "SELECT @@aurora_server_id")[0][0]
            assert server_id == reader_id, (
                f"attempt {attempt}: a session through the custom READER endpoint with "
                f"StaticMembers=[{reader_id!r}] must land on that member; @@aurora_server_id "
                f"reports {server_id!r}"
            )
            read_only = _sql_rows(conn, "SELECT @@innodb_read_only")[0][0]
            assert read_only == 1, (
                f"attempt {attempt}: {reader_id!r} must be a read-only reader; "
                f"@@innodb_read_only reports {read_only!r}"
            )
        finally:
            conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
