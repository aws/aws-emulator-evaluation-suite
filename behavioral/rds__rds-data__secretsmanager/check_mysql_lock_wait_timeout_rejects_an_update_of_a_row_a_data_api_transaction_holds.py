"""mysql-lock-wait-timeout-rejects-an-update-of-a-row-a-data-api-transaction-holds."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-lock-wait-timeout-rejects-an-update-of-a-row-a-data-api-transaction-holds"
GROUP = "locking"
SERVICES = ["rds", "rds-data", "secretsmanager"]

# One Aurora Serverless v2 cluster per check (0.5 ACU floor) with the Data API on and a writer in
# the shared network's private subnets, reached only from the in-VPC runner. Both surfaces point
# at the SAME cluster: the Data API through its signed AWS API, the engine's own wire protocol
# through the writer endpoint the cluster publishes, which VPC DNS resolves privately. The
# admin-user password is managed by RDS in Secrets Manager; the native session reads it from there, so
# the two surfaces log in as the same database user with the same credential.

_DB = "simparitydb"
_USER = "simparity"
_PORTS = {"aurora-postgresql": 5432, "aurora-mysql": 3306}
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


def _provision(ctx, engine, count=1):
    """Create `count` Data API clusters of `engine` with a private writer each, wait until both
    surfaces answer, and return their handles. One teardown deletes all of them."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    port = _PORTS[engine]
    base = ctx.unique_name("sim2real-behav-xsurf-")
    subnet_group = f"{base}-subnets"
    sg_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real data api and native sql",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    dbs = []
    ctx.on_cleanup(lambda: _delete_clusters(rds, ec2, dbs, subnet_group, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real data api and native sql",
        SubnetIds=network.private_subnet_ids,
        Tags=_TAGS,
    )
    for n in range(count):
        cluster_id = f"{base}-c{n}"
        db = {"clusterId": cluster_id, "instanceId": f"{cluster_id}-i", "engine": engine}
        dbs.append(db)
        db["resourceArn"] = rds.create_db_cluster(
            DBClusterIdentifier=cluster_id,
            Engine=engine,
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
            DBClusterIdentifier=cluster_id,
            Engine=engine,
            DBInstanceClass="db.serverless",
            PubliclyAccessible=False,
            Tags=_TAGS,
        )
    return [_await_cluster(ctx, db) for db in dbs]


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
        f"the managed master secret must hold the master user {_USER!r}; it holds "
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
    """A native session on the cluster's writer endpoint, retried while the endpoint warms up."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            if db["engine"] == "aurora-postgresql":
                import psycopg

                return psycopg.connect(
                    host=db["host"], port=int(db["port"]), user=_USER, password=db["password"],
                    dbname=_DB, connect_timeout=20, autocommit=autocommit,
                )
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


def _close(*conns):
    for conn in conns:
        if conn is not None:
            conn.close()


def _delete_clusters(rds, ec2, dbs, subnet_group_name, sg_id):
    """Delete the writers, then the clusters (no final snapshot; each RDS-managed admin-user secret
    goes with its cluster), wait for their network interfaces to detach, then delete the subnet
    group and the security group. Every step runs even if an earlier one fails; then the teardown
    raises naming each step that failed."""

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
                raise TimeoutError(f"{len(enis)} network interface(s) still attached after {timeout_s}s")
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
        ("network interfaces", lambda: _enis_detached(180)),
        ("subnet group", lambda: _gone(
            [(
                lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
                lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            )],
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 90,
        )),
        ("security group", lambda: _gone(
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
        raise RuntimeError(f"cross-surface teardown failed for {len(dbs)} cluster(s): {'; '.join(failures)}")


def _native_error(conn, statement):
    """(errno, message) a native statement raised; an unexpected success raises."""
    import pymysql

    try:
        rows = _rows(conn, statement)
    except pymysql.MySQLError as exc:
        return exc.args[0], exc.args[1]
    raise AssertionError(f"expected {statement!r} to be refused, but it returned {rows!r}")


# timing:real-time — lease: 1 s
@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A native UPDATE of a row an open Data API transaction holds is rejected with 1205 after
    innodb_lock_wait_timeout and writes nothing; a neighbouring row updates at once, and after
    CommitTransaction the UPDATE succeeds.
    Reference: https://dev.mysql.com/doc/refman/8.0/en/innodb-parameters.html#sysvar_innodb_lock_wait_timeout
    """
    db = _provision(ctx, "aurora-mysql")[0]
    _grade(ctx, db)


def _grade(ctx, db) -> None:
    table = "sim2real_lockwait"
    _sql(ctx, db, f"CREATE TABLE {table} (id INT PRIMARY KEY, holder VARCHAR(32) NOT NULL) ENGINE=InnoDB")
    _sql(ctx, db, f"INSERT INTO {table} (id, holder) VALUES (1, 'free'), (2, 'free')")
    native = _connect(db, autocommit=False)
    txn = None
    try:
        _rows(native, "SET SESSION innodb_lock_wait_timeout = 1")
        assert _rows(native, "SELECT @@SESSION.innodb_lock_wait_timeout") == [(1,)], (
            "the session's innodb_lock_wait_timeout must read back as 1"
        )
        txn = _begin(ctx, db)
        held = _sql(ctx, db, f"UPDATE {table} SET holder = 'data-api' WHERE id = 1", txn=txn)
        assert held["numberOfRecordsUpdated"] == 1, f"the locking UPDATE must touch 1 row; got {held!r}"

        _rows(native, f"UPDATE {table} SET holder = 'native' WHERE id = 2")
        native.commit()

        errno, message = _native_error(native, f"UPDATE {table} SET holder = 'native' WHERE id = 1")
        assert errno == 1205, (
            f"an UPDATE of a row the Data API transaction holds must time out with 1205; got "
            f"{errno!r}: {message!r}"
        )
        assert message == "Lock wait timeout exceeded; try restarting transaction", (
            f"unexpected 1205 message: {message!r}"
        )
        native.rollback()
        own = _sql(ctx, db, f"SELECT holder FROM {table} WHERE id = 1", txn=txn)["records"]
        assert own == [[{"stringValue": "data-api"}]], (
            f"the timed-out native UPDATE must not have changed the held row; got {own!r}"
        )
        status = _commit(ctx, db, txn)
        txn = None
        assert status == "Transaction Committed", (
            f"CommitTransaction must report 'Transaction Committed'; got {status!r}"
        )
        _rows(native, f"UPDATE {table} SET holder = 'native' WHERE id = 1")
        native.commit()
    finally:
        if txn is not None:
            _rollback(ctx, db, txn)
        native.close()
    final = _sql(ctx, db, f"SELECT id, holder FROM {table} ORDER BY id")["records"]
    assert final == [
        [{"longValue": 1}, {"stringValue": "native"}],
        [{"longValue": 2}, {"stringValue": "native"}],
    ], f"after the commit the native UPDATE of row 1 must land; got {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
