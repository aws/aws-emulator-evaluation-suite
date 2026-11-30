"""data-api-open-transaction-is-invisible-to-a-native-mysql-session-until-commit."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-api-open-transaction-is-invisible-to-a-native-mysql-session-until-commit"
GROUP = "transactions"
SERVICES = ["rds", "rds-data", "secretsmanager"]

# One Aurora MySQL Serverless v2 cluster (0.5 ACU floor) with the Data API on and a writer in the
# shared network's private subnets, reached only from the in-VPC runner. Both surfaces point at the
# SAME cluster: the Data API through its signed AWS API, the engine's own wire protocol through the
# writer endpoint the cluster publishes, which VPC DNS resolves privately. The admin-user password
# is managed by RDS in Secrets Manager; the native session reads it from there, so the two surfaces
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
    """Create one Aurora MySQL Data API cluster with a private writer, wait until both surfaces
    answer, and return its handle."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    base = ctx.unique_name("sim2real-behav-xsurf-")
    subnet_group = f"{base}-subnets"
    sg_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real data api and native sql",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    db = {"clusterId": f"{base}-c0", "instanceId": f"{base}-c0-i"}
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
        Engine="aurora-mysql",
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
        Engine="aurora-mysql",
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


def _commit(ctx, db, txn):
    return ctx.client("rds-data").commit_transaction(
        resourceArn=db["resourceArn"], secretArn=db["secretArn"], transactionId=txn
    )["transactionStatus"]


def _rollback(ctx, db, txn):
    return ctx.client("rds-data").rollback_transaction(
        resourceArn=db["resourceArn"], secretArn=db["secretArn"], transactionId=txn
    )["transactionStatus"]


def _connect(db, *, autocommit=True, budget_s=120):
    """A native MySQL session on the cluster's writer endpoint, retried while it warms up."""
    import pymysql

    deadline = time.monotonic() + budget_s
    while True:
        try:
            return pymysql.connect(
                host=db["host"], port=int(db["port"]), user=_USER, password=db["password"],
                database=_DB, connect_timeout=20, autocommit=autocommit,
            )
        except Exception as exc:  # noqa: BLE001 - endpoint warm-up; the deadline raises below
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no native MySQL session on the published writer endpoint within "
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
    """A row inserted in an open Data API transaction is invisible to a native MySQL session until
    CommitTransaction, and a rolled-back transaction leaves nothing it can see.
    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_BeginTransaction.html
    """
    db = _provision(ctx)
    _grade(ctx, db)


def _grade(ctx, db) -> None:
    table = "sim2real_dapi_txn_vis"
    token = uuid.uuid4().hex
    _sql(ctx, db, f"CREATE TABLE {table} (id INT PRIMARY KEY, label VARCHAR(64) NOT NULL) ENGINE=InnoDB")
    native = _connect(db)
    try:
        txn = _begin(ctx, db)
        _sql(ctx, db, f"INSERT INTO {table} (id, label) VALUES (1, '{token}-kept')", txn=txn)
        inside = _sql(ctx, db, f"SELECT count(*) FROM {table}", txn=txn)["records"]
        assert inside == [[{"longValue": 1}]], (
            f"the open transaction must read its own insert; got {inside!r}"
        )
        early = _rows(native, f"SELECT id, label FROM {table}")
        assert early == [], (
            "a native session must not see a row inserted inside an uncommitted Data API "
            f"transaction; it read {early!r}"
        )
        outside = _sql(ctx, db, f"SELECT count(*) FROM {table}")["records"]
        assert outside == [[{"longValue": 0}]], (
            f"a non-transactional Data API read must not see the uncommitted row; got {outside!r}"
        )
        status = _commit(ctx, db, txn)
        assert status == "Transaction Committed", (
            f"CommitTransaction must report 'Transaction Committed'; got {status!r}"
        )
        committed = _rows(native, f"SELECT id, label FROM {table}")
        assert committed == [(1, f"{token}-kept")], (
            f"after CommitTransaction the native session must read the row; got {committed!r}"
        )

        txn2 = _begin(ctx, db)
        assert txn2 != txn, "each BeginTransaction must mint a distinct transactionId"
        _sql(ctx, db, f"INSERT INTO {table} (id, label) VALUES (2, '{token}-doomed')", txn=txn2)
        pending = _rows(native, f"SELECT id FROM {table} ORDER BY id")
        assert pending == [(1,)], (
            f"the second transaction's insert must stay invisible while it is open; got {pending!r}"
        )
        status2 = _rollback(ctx, db, txn2)
        assert status2 == "Rollback complete", (
            f"RollbackTransaction must report 'Rollback complete'; got {status2!r}"
        )
        final = _rows(native, f"SELECT id, label FROM {table} ORDER BY id")
    finally:
        native.close()
    assert final == [(1, f"{token}-kept")], (
        "a rolled-back Data API transaction must leave nothing a native session can read; "
        f"got {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
