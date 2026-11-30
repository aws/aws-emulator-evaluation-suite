"""serverless-v2-auto-pause-seconds-echoed-and-below-floor-refused."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-v2-auto-pause-seconds-echoed-and-below-floor-refused"
GROUP = "aurora-serverless-v2"
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_AUTO_PAUSE_SECONDS = 300  # the engine's documented floor for SecondsUntilAutoPause
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "serverless-v2-auto-pause-seconds-echoed-and-below-floor-refused"},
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
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except Exception as exc:  # noqa: BLE001 — a just-available endpoint refuses briefly
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no connection to {host}:{port} succeeded within {timeout_s}s; last {exc!r}"
                )
        time.sleep(interval_s)


def _refusal(fn):
    """The botocore Error dict (Code, Message) fn() raised; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as err:
        return err.response.get("Error", {})
    raise AssertionError(
        f"the call was ACCEPTED and returned "
        f"{ {k: v for k, v in resp.items() if k != 'ResponseMetadata'} !r}"
    )


_BELOW_FLOOR = 299
# The message is RDS's InvalidParameterValue text for a SecondsUntilAutoPause outside 300..86400.
_BELOW_FLOOR_MESSAGE = "SecondsUntilAutoPause must be from 300 to 86400 seconds."


@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane",
      "concern:negative-classes", "concern:representation", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """A MinCapacity-0 cluster echoes its SecondsUntilAutoPause of 300, the documented floor, while
    a held session stays usable; a modify to 299 is refused with InvalidParameterValue and leaves
    the configured idle period untouched.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ServerlessV2ScalingConfiguration.html
    """
    rds = ctx.client("rds")
    engine = "aurora-postgresql"
    version = _default_engine_version(rds, engine)
    configured = {"MinCapacity": 0.0, "MaxCapacity": 1.0,
                  "SecondsUntilAutoPause": _AUTO_PAUSE_SECONDS}

    teardown = {}
    sg_id = _open_sg(ctx, 5432, teardown)
    subnet_group = _network_db_subnet_group(ctx, rds, teardown)

    cl_id = ctx.unique_name("sim2real-behav-sv2hold-")
    created = rds.create_db_cluster(
        DBClusterIdentifier=cl_id,
        Engine=engine,
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DatabaseName=_DB,
        ServerlessV2ScalingConfiguration=dict(configured),
        BackupRetentionPeriod=1,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id, teardown))
    assert created.get("ServerlessV2ScalingConfiguration") == configured, (
        f"CreateDBCluster echoes {created.get('ServerlessV2ScalingConfiguration')!r}, expected "
        f"exactly {configured!r}"
    )

    inst_id = ctx.unique_name("sim2real-behav-sv2hwrt-")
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
    assert cluster.get("ServerlessV2ScalingConfiguration") == configured, (
        f"DescribeDBClusters reports {cluster.get('ServerlessV2ScalingConfiguration')!r}, "
        f"expected exactly {configured!r}"
    )
    endpoint, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster.get("Port") or 5432))

    held = _connect_with_retry(endpoint, port, _DB)
    try:
        assert _sql_rows(held, "SELECT 1") == [(1,)], "the held session must itself be usable"

        error = _refusal(lambda: rds.modify_db_cluster(
            DBClusterIdentifier=cl_id,
            ApplyImmediately=True,
            ServerlessV2ScalingConfiguration={"SecondsUntilAutoPause": _BELOW_FLOOR},
        ))
        assert error.get("Code") == "InvalidParameterValue", (
            f"SecondsUntilAutoPause {_BELOW_FLOOR}, below the documented 300 s floor, must be "
            f"refused InvalidParameterValue; got {error!r}"
        )
        assert error.get("Message") == _BELOW_FLOOR_MESSAGE, (
            f"expected the message {_BELOW_FLOOR_MESSAGE!r}, got {error.get('Message')!r}"
        )
        still = _cluster(rds, cl_id)
        assert still["ServerlessV2ScalingConfiguration"] == configured, (
            f"the refused modify must leave the scaling config at {configured!r}; it reads "
            f"{still['ServerlessV2ScalingConfiguration']!r}"
        )
        assert not still.get("PendingModifiedValues"), (
            f"the refused modify must queue no pending change; got "
            f"{still.get('PendingModifiedValues')!r}"
        )
        assert _sql_rows(held, "SELECT 2") == [(2,)], (
            "the held session must still be usable after the refused modify"
        )
    finally:
        held.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
