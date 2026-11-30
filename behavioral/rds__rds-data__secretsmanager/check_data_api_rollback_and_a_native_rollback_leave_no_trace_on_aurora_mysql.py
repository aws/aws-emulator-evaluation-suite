"""data-api-rollback-and-a-native-rollback-leave-no-trace-on-aurora-mysql."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-api-rollback-and-a-native-rollback-leave-no-trace-on-aurora-mysql"
GROUP = "transactions"
SERVICES = ["rds", "rds-data", "secretsmanager"]

# One Aurora Serverless v2 cluster with the Data API on and a writer in the shared network's
# private subnets, reached only from the in-VPC runner. Both surfaces point at the SAME cluster:
# the Data API through its signed AWS API, the engine's own wire protocol through the writer
# endpoint the cluster publishes, which VPC DNS resolves privately. The admin-user password is
# managed by RDS in Secrets Manager; the native session reads it from there, so the two surfaces
# log in as the same database user with the same credential.

_DB = "simparitydb"
_USER = "simparity"
_PORT = 3306
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "rds-data-native-cross-surface"},
]


def _wait_until(probe, predicate, *, timeout_s, interval_s=10.0):
    """probe() until predicate(value) holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition never met within {timeout_s}s; last observed {last!r}")
        time.sleep(interval_s)


def _provision(ctx):
    """Create one aurora-mysql Data API cluster with a private writer, wait until both surfaces
    answer, and return its handle. The teardown deletes it."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    base = ctx.unique_name("sim2real-behav-rbtw-")
    subnet_group = f"{base}-subnets"
    sg_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real data api and native sql",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    db = {"clusterId": f"{base}-c", "instanceId": f"{base}-c-i", "engine": "aurora-mysql"}
    ctx.on_cleanup(lambda: _delete_cluster(rds, ec2, db, subnet_group, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(_PORT)],
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real data api and native sql",
        SubnetIds=network.private_subnet_ids,
        Tags=_TAGS,
    )
    db["resourceArn"] = rds.create_db_cluster(
        DBClusterIdentifier=db["clusterId"],
        Engine=db["engine"],
        DatabaseName=_DB,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        Tags=_TAGS,
    )["DBCluster"]["DBClusterArn"]
    rds.create_db_instance(
        DBInstanceIdentifier=db["instanceId"],
        DBClusterIdentifier=db["clusterId"],
        Engine=db["engine"],
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_TAGS,
    )
    return _await_cluster(ctx, db)


def _await_cluster(ctx, db):
    """Wait for the writer and the cluster, read the managed credential, and wait until the Data
    API and a native login both succeed. Returns the handle with every address and credential."""
    rds = ctx.client("rds")
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db["instanceId"])["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda status: status == "available",
        timeout_s=1500,
        interval_s=15,
    )
    cluster = _wait_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=db["clusterId"])["DBClusters"][0],
        lambda c: c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=900,
        interval_s=15,
    )
    assert cluster["HttpEndpointEnabled"] is True, (
        f"a cluster created with EnableHttpEndpoint must report HttpEndpointEnabled=True; got "
        f"{cluster['HttpEndpointEnabled']!r}"
    )
    db["secretArn"] = cluster["MasterUserSecret"]["SecretArn"]
    secret = json.loads(
        ctx.client("secretsmanager").get_secret_value(SecretId=db["secretArn"])["SecretString"]
    )
    assert secret["username"] == _USER, (
        f"the managed admin secret must hold the admin user {_USER!r}; it holds "
        f"{secret['username']!r}"
    )
    db["password"] = secret["password"]
    db["host"], db["port"] = ctx.endpoint_host(cluster["Endpoint"], int(cluster["Port"]))
    _wait_data_api_ready(ctx, db)
    _connect(db, budget_s=600).close()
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


def _sql(ctx, db, sql, *, txn=None, params=None, **extra):
    """One Data API ExecuteStatement on `db`, inside `txn` when given."""
    req = {
        "resourceArn": db["resourceArn"], "secretArn": db["secretArn"], "database": _DB,
        "sql": sql, **extra,
    }
    if txn is not None:
        req["transactionId"] = txn
    if params:
        req["parameters"] = params
    return ctx.client("rds-data").execute_statement(**req)


def _begin(ctx, db):
    return ctx.client("rds-data").begin_transaction(
        resourceArn=db["resourceArn"], secretArn=db["secretArn"], database=_DB
    )["transactionId"]


def _rollback(ctx, db, txn):
    return ctx.client("rds-data").rollback_transaction(
        resourceArn=db["resourceArn"], secretArn=db["secretArn"], transactionId=txn
    )["transactionStatus"]


def _connect(db, *, autocommit=True, budget_s=120):
    """A native session on the cluster's writer endpoint, retried while the endpoint warms up."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            import pymysql

            return pymysql.connect(
                host=db["host"], port=int(db["port"]), user=_USER, password=db["password"],
                database=_DB, connect_timeout=20, autocommit=autocommit,
            )
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 - endpoint warm-up; the deadline raises below
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no native {db['engine']} session on the published writer endpoint within "
                    f"{budget_s}s: {type(exc).__name__}: {exc}"
                ) from exc
        time.sleep(2)


def _rows(conn, statement, args=None):
    """Run one native statement; its rows as tuples ([] when it returns no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement, args)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _delete_cluster(rds, ec2, db, subnet_group_name, sg_id):
    """Delete the writer, then the cluster (no final snapshot; the RDS-managed admin-user secret
    goes with it), wait for its network interfaces to detach, then delete the subnet group and the
    security group. Every step runs even if an earlier one fails; then the teardown raises naming
    each step that failed."""

    def _gone(delete, describe, gone_code, busy_codes, timeout_s):
        deadline = time.monotonic() + timeout_s
        accepted = False
        while True:
            try:
                if not accepted:
                    delete()
                    accepted = True
                describe()
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone_code:
                    return
                if code not in busy_codes:
                    raise
            if time.monotonic() >= deadline:
                raise TimeoutError(f"still present after {timeout_s}s")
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
                raise TimeoutError(f"{len(enis)} network interface(s) still attached after {timeout_s}s")
            time.sleep(15)

    steps = [
        ("writer", lambda: _gone(
            lambda: rds.delete_db_instance(DBInstanceIdentifier=db["instanceId"], SkipFinalSnapshot=True),
            lambda: rds.describe_db_instances(DBInstanceIdentifier=db["instanceId"]),
            "DBInstanceNotFound", {"InvalidDBInstanceState"}, 900,
        )),
        ("cluster", lambda: _gone(
            lambda: rds.delete_db_cluster(DBClusterIdentifier=db["clusterId"], SkipFinalSnapshot=True),
            lambda: rds.describe_db_clusters(DBClusterIdentifier=db["clusterId"]),
            "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"}, 450,
        )),
        ("network interfaces", lambda: _enis_detached(180)),
        ("subnet group", lambda: _gone(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
            lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 90,
        )),
        ("security group", lambda: _gone(
            lambda: ec2.delete_security_group(GroupId=sg_id),
            lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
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
        raise RuntimeError(f"cross-surface teardown failed: {'; '.join(failures)}")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RollbackTransaction discards a Data API INSERT and UPDATE for both a native session and a
    later Data API SELECT, and a native session's own ROLLBACK discards its INSERT for the Data
    API, on Aurora MySQL.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html
    """
    db = _provision(ctx)
    _grade(ctx, db)


def _grade(ctx, db) -> None:
    table = "sim2real_rollback_both_ways_mysql"
    token = uuid.uuid4().hex
    _sql(ctx, db, f"CREATE TABLE {table} (id INT PRIMARY KEY, label VARCHAR(64) NOT NULL) ENGINE=InnoDB")
    _sql(ctx, db, f"INSERT INTO {table} (id, label) VALUES (1, '{token}-base')")
    native = _connect(db, autocommit=False)
    try:
        # --- (1) A Data API transaction INSERTs a row and UPDATEs another, then is rolled back.
        txn = _begin(ctx, db)
        _sql(ctx, db, f"INSERT INTO {table} (id, label) VALUES (2, '{token}-doomed-insert')", txn=txn)
        _sql(ctx, db, f"UPDATE {table} SET label = '{token}-doomed-update' WHERE id = 1", txn=txn)
        inside = _sql(ctx, db, f"SELECT id, label FROM {table} ORDER BY id", txn=txn)["records"]
        want_inside = [
            [{"longValue": 1}, {"stringValue": f"{token}-doomed-update"}],
            [{"longValue": 2}, {"stringValue": f"{token}-doomed-insert"}],
        ]
        assert inside == want_inside, (
            f"the open transaction must read its own INSERT and UPDATE; expected {want_inside!r}, "
            f"got {inside!r}"
        )
        while_open = _rows(native, f"SELECT id, label FROM {table} ORDER BY id")
        assert while_open == [(1, f"{token}-base")], (
            "a native session must not see an uncommitted Data API INSERT or UPDATE; got "
            f"{while_open!r}"
        )
        status = _rollback(ctx, db, txn)
        assert status == "Rollback complete", (
            f"RollbackTransaction must report 'Rollback complete'; got {status!r}"
        )

        # End the native read-only transaction so the next read takes a fresh REPEATABLE READ
        # snapshot instead of reusing the one pinned before the rollback.
        native.commit()
        after_native = _rows(native, f"SELECT id, label FROM {table} ORDER BY id")
        assert after_native == [(1, f"{token}-base")], (
            "a native session must see neither the rolled-back INSERT nor the rolled-back UPDATE; "
            f"got {after_native!r}"
        )
        after_api = _sql(ctx, db, f"SELECT id, label FROM {table} ORDER BY id")["records"]
        want_after = [[{"longValue": 1}, {"stringValue": f"{token}-base"}]]
        assert after_api == want_after, (
            f"a Data API SELECT outside the transaction must agree that the INSERT and UPDATE are "
            f"gone; expected {want_after!r}, got {after_api!r}"
        )
        agree = [(r[0]["longValue"], r[1]["stringValue"]) for r in after_api]
        assert agree == after_native, (
            f"the Data API and the native session must report identical surviving rows; Data API "
            f"{agree!r} vs native {after_native!r}"
        )

        # --- (2) A native transaction INSERTs a row, then is rolled back natively.
        _rows(native, f"INSERT INTO {table} (id, label) VALUES (3, '{token}-native-doomed')")
        pending = _sql(ctx, db, f"SELECT id FROM {table} ORDER BY id")["records"]
        assert pending == [[{"longValue": 1}]], (
            f"the Data API must not see an uncommitted native INSERT; got {pending!r}"
        )
        native.rollback()
        final_native = _rows(native, f"SELECT id, label FROM {table} ORDER BY id")
    finally:
        native.close()
    assert final_native == [(1, f"{token}-base")], (
        f"the native session's own rollback must leave only the baseline row; got {final_native!r}"
    )
    final_api = _sql(ctx, db, f"SELECT id, label FROM {table} ORDER BY id")["records"]
    assert final_api == [[{"longValue": 1}, {"stringValue": f"{token}-base"}]], (
        f"the Data API must see nothing of the rolled-back native INSERT; got {final_api!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
