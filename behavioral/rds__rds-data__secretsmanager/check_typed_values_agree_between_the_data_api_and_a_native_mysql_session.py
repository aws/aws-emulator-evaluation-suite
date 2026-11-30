"""typed-values-agree-between-the-data-api-and-a-native-mysql-session."""

from __future__ import annotations

import datetime
import decimal
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "typed-values-agree-between-the-data-api-and-a-native-mysql-session"
GROUP = "types"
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """decimal(38,9), datetime(6), json, blob and NULL values written on either surface read back
    on both, natively, as Field arms and as formatRecordsAs=JSON; a BIGINT UNSIGNED value above
    Long range round-trips natively but makes the Data API's own read of it fail.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html#data-api.calling
    """
    db = _provision(ctx)
    _grade(ctx, db)


def _grade(ctx, db) -> None:
    table = "sim2real_typed_xsurf_mysql"
    unsigned_max = 18446744073709551615
    native = _connect(db)
    try:
        _rows(
            native,
            f"CREATE TABLE {table} (id INT PRIMARY KEY, big_val BIGINT UNSIGNED, dec_val DECIMAL(38,9), "
            "dt_val DATETIME(6), doc_val JSON, blob_col BLOB, note_val VARCHAR(64)) ENGINE=InnoDB",
        )
        _rows(
            native,
            f"INSERT INTO {table} VALUES (1, %s, %s, %s, %s, %s, %s)",
            (
                unsigned_max,
                decimal.Decimal("12345678901234567890123456789.123456789"),
                datetime.datetime(2026, 10, 23, 12, 34, 56, 789012),
                '{"k": [1, 2], "s": "x"}',
                b"\x00\x01\xff\xde\xad\xbe\xef",
                None,
            ),
        )
        ins = _sql(
            ctx, db,
            f"INSERT INTO {table} VALUES (2, :big_val, :dec_val, :dt_val, :doc_val, :blob_val, :note_val)",
            params=[
                {"name": "big_val", "value": {"stringValue": "123456789012345"}},
                {"name": "dec_val", "value": {"stringValue": "-0.000000001"}, "typeHint": "DECIMAL"},
                {"name": "dt_val", "value": {"stringValue": "2001-02-03 04:05:06.789012"}, "typeHint": "TIMESTAMP"},
                {"name": "doc_val", "value": {"stringValue": '{"a": null}'}, "typeHint": "JSON"},
                {"name": "blob_val", "value": {"isNull": True}},
                {"name": "note_val", "value": {"isNull": True}},
            ],
        )
        assert ins["numberOfRecordsUpdated"] == 1, f"the typed Data API INSERT must write 1 row; got {ins!r}"

        got_native = _rows(
            native, f"SELECT id, big_val, dec_val, dt_val, doc_val, blob_col, note_val FROM {table} ORDER BY id"
        )
    finally:
        native.close()
    assert got_native[0][:3] == (1, unsigned_max, decimal.Decimal("12345678901234567890123456789.123456789")), (
        f"a native session must read row 1's bigint-unsigned-max and decimal as written; got {got_native[0]!r}"
    )
    assert got_native[0][3] == datetime.datetime(2026, 10, 23, 12, 34, 56, 789012), (
        f"a native session must read row 1's datetime(6) as written; got {got_native[0][3]!r}"
    )
    assert json.loads(got_native[0][4]) == {"k": [1, 2], "s": "x"}, (
        f"a native session must read row 1's JSON as written; got {got_native[0][4]!r}"
    )
    assert got_native[0][5] == b"\x00\x01\xff\xde\xad\xbe\xef", (
        f"a native session must read row 1's BLOB as written; got {got_native[0][5]!r}"
    )
    assert got_native[0][6] is None, f"row 1's note must read back NULL; got {got_native[0][6]!r}"

    assert got_native[1][:3] == (2, 123456789012345, decimal.Decimal("-0.000000001")), (
        f"a native session must read row 2's bigint and decimal as the Data API wrote them; got {got_native[1]!r}"
    )
    assert got_native[1][3] == datetime.datetime(2001, 2, 3, 4, 5, 6, 789012), (
        f"a native session must read row 2's datetime(6) as the Data API wrote it; got {got_native[1][3]!r}"
    )
    assert json.loads(got_native[1][4]) == {"a": None}, (
        f"a native session must read row 2's JSON as the Data API wrote it; got {got_native[1][4]!r}"
    )
    assert got_native[1][5:] == (None, None), (
        f"row 2's BLOB and note must both read back NULL; got {got_native[1][5:]!r}"
    )

    # row 1's non-overflowing columns agree through the Data API, in both response forms
    row1_records = _sql(
        ctx, db, f"SELECT id, dec_val, dt_val, doc_val, blob_col, note_val FROM {table} WHERE id = 1"
    )["records"]
    want_row1_records = [[
        {"longValue": 1},
        {"stringValue": "12345678901234567890123456789.123456789"},
        {"stringValue": "2026-10-23 12:34:56.789012"},
        {"stringValue": '{"k":[1,2],"s":"x"}'},
        {"blobValue": b"\x00\x01\xff\xde\xad\xbe\xef"},
        {"isNull": True},
    ]]
    assert row1_records == want_row1_records, (
        f"row 1's Field arms must carry each value as written; expected {want_row1_records!r}, "
        f"got {row1_records!r}"
    )
    row1_json = json.loads(_sql(
        ctx, db, f"SELECT id, dec_val, dt_val, doc_val, blob_col, note_val FROM {table} WHERE id = 1",
        formatRecordsAs="JSON",
    )["formattedRecords"])
    want_row1_json = [{
        "id": 1, "dec_val": "12345678901234567890123456789.123456789",
        "dt_val": "2026-10-23 12:34:56.789012", "doc_val": '{"k":[1,2],"s":"x"}',
        "blob_col": "AAH/3q2+7w==", "note_val": None,
    }]
    assert row1_json == want_row1_json, (
        f"formatRecordsAs=JSON for row 1 must carry the same values; expected {want_row1_json!r}, "
        f"got {row1_json!r}"
    )

    # row 2's BIGINT UNSIGNED value fits signed Long range, so it agrees through the Data API too
    row2_records = _sql(
        ctx, db, f"SELECT id, big_val, dec_val, dt_val, doc_val, blob_col, note_val FROM {table} WHERE id = 2"
    )["records"]
    want_row2_records = [[
        {"longValue": 2}, {"longValue": 123456789012345},
        {"stringValue": "-0.000000001"}, {"stringValue": "2001-02-03 04:05:06.789012"},
        {"stringValue": '{"a":null}'}, {"isNull": True}, {"isNull": True},
    ]]
    assert row2_records == want_row2_records, (
        f"row 2's Field arms must carry each value as the Data API wrote it; expected "
        f"{want_row2_records!r}, got {row2_records!r}"
    )
    row2_json = json.loads(_sql(
        ctx, db, f"SELECT id, big_val, dec_val, dt_val, doc_val, blob_col, note_val FROM {table} WHERE id = 2",
        formatRecordsAs="JSON",
    )["formattedRecords"])
    want_row2_json = [{
        "id": 2, "big_val": 123456789012345, "dec_val": "-0.000000001",
        "dt_val": "2001-02-03 04:05:06.789012", "doc_val": '{"a":null}',
        "blob_col": None, "note_val": None,
    }]
    assert row2_json == want_row2_json, (
        f"formatRecordsAs=JSON for row 2 must carry the same values; expected {want_row2_json!r}, "
        f"got {row2_json!r}"
    )

    # row 1's BIGINT UNSIGNED value exceeds signed Long range: the Data API's own read of it fails,
    # in both response forms, even though the native session reads it correctly (asserted above)
    want_message = (
        f"Exception when parsing result set: Value {unsigned_max} is outside of valid range "
        "for type Long"
    )
    try:
        _sql(ctx, db, f"SELECT big_val FROM {table} WHERE id = 1")
        raise AssertionError("expected the Data API read of the unsigned-max row to be refused")
    except ClientError as exc:
        error = exc.response["Error"]
    assert error["Code"] == "DatabaseErrorException", (
        f"reading a BIGINT UNSIGNED value above Long range must fail DatabaseErrorException; got {error!r}"
    )
    assert error["Message"] == want_message, f"unexpected DatabaseErrorException message: {error['Message']!r}"

    try:
        _sql(ctx, db, f"SELECT big_val FROM {table} WHERE id = 1", formatRecordsAs="JSON")
        raise AssertionError("expected the formatRecordsAs=JSON read of the unsigned-max row to be refused")
    except ClientError as exc:
        json_error = exc.response["Error"]
    assert json_error == error, (
        f"formatRecordsAs=JSON must fail the same way as the records form; got {json_error!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
