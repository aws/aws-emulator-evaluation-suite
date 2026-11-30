"""data-api-rows-survive-cluster-snapshot-restore."""

from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-api-rows-survive-cluster-snapshot-restore"
GROUP = "snapshot-restore"
SERVICES = ["rds", "rds-data", "secretsmanager"]

# One Aurora PostgreSQL Serverless v2 cluster (0.5 ACU floor) with the Data API on and a writer in
# the shared network's private subnets, plus one cluster restored from its snapshot. Both
# clusters share one subnet group and one security group admitting only the in-VPC runner on
# 5432. The admin-user password is managed by RDS in Secrets Manager on both clusters.

_DB = "simparitydb"
_USER = "simparity"
_PORT = 5432
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "rds-data-snapshot-restore"},
]


def _wait_until(probe, predicate, *, timeout_s, interval_s=15.0, desc="condition"):
    """probe() until predicate(value) holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{desc} never met within {timeout_s}s; last observed {last!r}")
        time.sleep(interval_s)


def _network_resources(ctx):
    """One subnet group and one security group over the shared network's private subnets,
    admitting only the in-VPC runner on the engine port. One teardown deletes both clusters this
    check creates (closing over the mutable ``dbs`` list), then the network resources."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    network = ctx.network()
    base = ctx.unique_name("sim2real-behav-snaprestore-")
    subnet_group = f"{base}-subnets"
    sg_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real data api snapshot restore",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    dbs: list[dict] = []
    ctx.on_cleanup(lambda: _delete_clusters(rds, ec2, dbs, subnet_group, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(_PORT)],
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real data api snapshot restore",
        SubnetIds=network.private_subnet_ids,
        Tags=_TAGS,
    )
    return subnet_group, sg_id, dbs


def _create_source_cluster(ctx, subnet_group, sg_id, dbs):
    """Create the source cluster and its writer; append its handle to ``dbs`` so the shared
    teardown picks it up."""
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-behav-snapsrc-")
    instance_id = f"{cluster_id}-i"
    db = {"clusterId": cluster_id, "instanceId": instance_id}
    dbs.append(db)
    db["resourceArn"] = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DatabaseName=_DB,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        Tags=_TAGS,
    )["DBCluster"]["DBClusterArn"]
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    return db


def _await_cluster(ctx, db):
    """Wait for the writer and the cluster to reach 'available' with an active managed secret
    and the Data API enabled, then wait until the Data API itself answers. Returns the handle
    with its host/port and secret ARN."""
    rds = ctx.client("rds")
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db["instanceId"])["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda status: status == "available",
        timeout_s=1500,
        desc=f"instance {db['instanceId']} available",
    )
    cluster = _wait_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=db["clusterId"])["DBClusters"][0],
        lambda c: c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active"
        and c.get("HttpEndpointEnabled") is True,
        timeout_s=900,
        desc=f"cluster {db['clusterId']} available with an active secret and the Data API on",
    )
    db["secretArn"] = cluster["MasterUserSecret"]["SecretArn"]
    db["host"], db["port"] = ctx.endpoint_host(cluster["Endpoint"], int(cluster["Port"]))
    _wait_data_api_ready(ctx, db)
    return db


def _wait_data_api_ready(ctx, db, timeout_s=600):
    """A trivial ExecuteStatement until the Data API accepts one; only start-up codes retry."""
    data = ctx.client("rds-data")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            data.execute_statement(
                resourceArn=db["resourceArn"], secretArn=db["secretArn"], database=_DB,
                sql="SELECT 1",
            )
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code not in (
                "DatabaseResumingException",
                "HttpEndpointNotEnabledException",
                "DatabaseNotFoundException",
                "ServiceUnavailableError",
                "DatabaseUnavailableException",
            ) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _sql(ctx, db, sql, *, params=None):
    """One Data API ExecuteStatement on ``db``."""
    req = {
        "resourceArn": db["resourceArn"], "secretArn": db["secretArn"], "database": _DB,
        "sql": sql,
    }
    if params:
        req["parameters"] = params
    return ctx.client("rds-data").execute_statement(**req)


def _create_snapshot(ctx, cluster_id):
    """CreateDBClusterSnapshot and wait until it is available; registers its own cleanup."""
    rds = ctx.client("rds")
    snap_id = ctx.unique_name("sim2real-behav-snaprestore-snap-")
    rds.create_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=cluster_id)
    ctx.on_cleanup(lambda: _teardown_snapshot(rds, snap_id))
    _wait_until(
        lambda: rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)[
            "DBClusterSnapshots"
        ][0]["Status"],
        lambda status: status == "available",
        timeout_s=900,
        desc=f"cluster snapshot {snap_id} available",
    )
    return snap_id


def _teardown_snapshot(rds, snap_id):
    try:
        rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
            raise


def _restore_cluster(ctx, snap_id, subnet_group, sg_id, dbs):
    """RestoreDBClusterFromSnapshot into a new cluster (no instance yet), append its handle to
    ``dbs``, create its writer, then ModifyDBCluster to turn the Data API on -- the restore
    operation itself takes no EnableHttpEndpoint parameter."""
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-behav-snaprestored-")
    instance_id = f"{cluster_id}-i"
    db = {"clusterId": cluster_id, "instanceId": instance_id}
    dbs.append(db)
    rds.restore_db_cluster_from_snapshot(
        DBClusterIdentifier=cluster_id,
        SnapshotIdentifier=snap_id,
        Engine="aurora-postgresql",
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DeletionProtection=False,
        Tags=_TAGS,
    )
    _wait_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]["Status"],
        lambda status: status == "available",
        timeout_s=900,
        desc=f"restored cluster {cluster_id} available",
    )
    # RestoreDBClusterFromSnapshot inherits the admin username but not RDS-managed password
    # status, so the restored cluster starts with no managed secret even though the source did;
    # ModifyDBCluster with the managed admin password enabled turns it back on explicitly.
    rds.modify_db_cluster(
        DBClusterIdentifier=cluster_id, ManageMasterUserPassword=True, ApplyImmediately=True,
    )
    _wait_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=600,
        desc=f"restored cluster {cluster_id} managed secret active",
    )
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda status: status == "available",
        timeout_s=1500,
        desc=f"restored instance {instance_id} available",
    )
    db["resourceArn"] = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0][
        "DBClusterArn"
    ]
    # Serverless v2 and provisioned clusters turn the Data API on through the dedicated
    # EnableHttpEndpoint operation; ModifyDBCluster's EnableHttpEndpoint parameter only applies
    # to Serverless v1.
    rds.enable_http_endpoint(ResourceArn=db["resourceArn"])
    return _await_cluster(ctx, db)


def _connect(db, password, *, budget_s=180):
    """A native psycopg session on the cluster's writer endpoint, retried while it warms up."""
    import psycopg

    deadline = time.monotonic() + budget_s
    while True:
        try:
            return psycopg.connect(
                host=db["host"], port=int(db["port"]), user=_USER, password=password,
                dbname=_DB, connect_timeout=20, autocommit=True,
            )
        except Exception as exc:  # noqa: BLE001 - endpoint warm-up; the deadline raises below
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no native session on the restored writer endpoint within {budget_s}s: "
                    f"{type(exc).__name__}: {exc}"
                ) from exc
            time.sleep(2)


def _rows(conn, statement):
    cur = conn.cursor()
    try:
        cur.execute(statement)
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _delete_clusters(rds, ec2, dbs, subnet_group_name, sg_id):
    """Delete every writer in ``dbs``, then every cluster (no final snapshot; each managed
    admin-user secret goes with its cluster), wait for their network interfaces to detach, then
    delete the subnet group and the security group. Every step runs even if an earlier one
    fails; the teardown then raises naming each step that failed."""

    def _gone(resources, gone_code, busy_codes, timeout_s):
        deadline = time.monotonic() + timeout_s
        pending = {i: False for i in range(len(resources))}
        while True:
            for i, accepted in list(pending.items()):
                delete, describe = resources[i]
                try:
                    if not accepted:
                        delete()
                        pending[i] = True
                    describe()
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == gone_code:
                        del pending[i]
                        continue
                    if code not in busy_codes:
                        raise
            if not pending:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{len(pending)} still present after {timeout_s}s")
            time.sleep(15)

    def _enis_detached(timeout_s):
        deadline = time.monotonic() + timeout_s
        while True:
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": "group-id", "Values": [sg_id]}]
            )["NetworkInterfaces"]
            if not enis:
                return
            if time.monotonic() >= deadline:
                ids = [e["NetworkInterfaceId"] for e in enis]
                raise TimeoutError(f"{ids} still attached after {timeout_s}s")
            time.sleep(15)

    def _instance(db):
        return (
            lambda: rds.delete_db_instance(DBInstanceIdentifier=db["instanceId"], SkipFinalSnapshot=True),
            lambda: rds.describe_db_instances(DBInstanceIdentifier=db["instanceId"]),
        )

    def _cluster(db):
        return (
            lambda: rds.delete_db_cluster(DBClusterIdentifier=db["clusterId"], SkipFinalSnapshot=True),
            lambda: rds.describe_db_clusters(DBClusterIdentifier=db["clusterId"]),
        )

    steps = [
        ("writers", lambda: _gone(
            [_instance(db) for db in dbs], "DBInstanceNotFound", {"InvalidDBInstanceState"}, 900,
        )),
        ("clusters", lambda: _gone(
            [_cluster(db) for db in dbs], "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"}, 450,
        )),
        (f"network interfaces in {sg_id}", lambda: _enis_detached(180)),
        (f"subnet group {subnet_group_name}", lambda: _gone(
            [(
                lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
                lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            )],
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 90,
        )),
        (f"security group {sg_id}", lambda: _gone(
            [(
                lambda: ec2.delete_security_group(GroupId=sg_id),
                lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
            )],
            "InvalidGroup.NotFound", {"DependencyViolation"}, 120,
        )),
    ]
    failures = []
    for what, step in steps:
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - every step runs; each failure is raised below
            failures.append(f"{what}: {exc!r}")
    if failures:
        raise RuntimeError(f"snapshot-restore teardown failed for {len(dbs)} cluster(s): {'; '.join(failures)}")


@tags(
    "axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e",
    "dp:native", "net:private", "plane:data",
)
def run(ctx) -> None:
    """Rows the Data API wrote before a cluster snapshot survive a restore from it: a Data API
    SELECT and a native SELECT on the restored cluster agree, and a row written after the
    snapshot is absent.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html
    """
    subnet_group, sg_id, dbs = _network_resources(ctx)
    source = _await_cluster(ctx, _create_source_cluster(ctx, subnet_group, sg_id, dbs))

    table = "sim2real_snap_restore"
    token = uuid.uuid4().hex
    _sql(ctx, source, f"CREATE TABLE {table} (id BIGINT PRIMARY KEY, label TEXT NOT NULL)")
    for i in (1, 2):
        resp = _sql(
            ctx, source, f"INSERT INTO {table} (id, label) VALUES (:id, :label)",
            params=[
                {"name": "id", "value": {"longValue": i}},
                {"name": "label", "value": {"stringValue": f"{token}-{i}"}},
            ],
        )
        assert resp["numberOfRecordsUpdated"] == 1, (
            f"a single-row INSERT through the Data API must report 1 record updated; got "
            f"{resp['numberOfRecordsUpdated']!r}"
        )

    snap_id = _create_snapshot(ctx, source["clusterId"])

    # Written AFTER the snapshot: must never appear on the restored cluster.
    after_resp = _sql(
        ctx, source, f"INSERT INTO {table} (id, label) VALUES (:id, :label)",
        params=[
            {"name": "id", "value": {"longValue": 3}},
            {"name": "label", "value": {"stringValue": f"{token}-3-after-snapshot"}},
        ],
    )
    assert after_resp["numberOfRecordsUpdated"] == 1, (
        f"the post-snapshot INSERT through the Data API must report 1 record updated; got "
        f"{after_resp['numberOfRecordsUpdated']!r}"
    )

    restored = _restore_cluster(ctx, snap_id, subnet_group, sg_id, dbs)

    want = [(1, f"{token}-1"), (2, f"{token}-2")]

    via_api = _sql(ctx, restored, f"SELECT id, label FROM {table} ORDER BY id")
    got_api = [
        (rec[0]["longValue"], rec[1]["stringValue"]) for rec in via_api["records"]
    ]
    assert got_api == want, (
        "a Data API SELECT on the restored cluster must return exactly the rows written before "
        f"the snapshot; expected {want!r}, got {got_api!r}"
    )

    secret = ctx.client("secretsmanager").get_secret_value(SecretId=restored["secretArn"])
    import json as _json

    password = _json.loads(secret["SecretString"])["password"]
    native = _connect(restored, password)
    try:
        got_native = _rows(native, f"SELECT id, label FROM {table} ORDER BY id")
    finally:
        native.close()
    assert got_native == want, (
        "a native session on the restored cluster's writer must return exactly the rows written "
        f"before the snapshot; expected {want!r}, got {got_native!r}"
    )
    assert 3 not in [row[0] for row in got_native], (
        f"the row written after the snapshot (id=3) must be absent from the restored cluster; "
        f"got {got_native!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
