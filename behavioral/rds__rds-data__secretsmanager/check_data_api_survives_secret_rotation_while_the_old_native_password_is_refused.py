"""data-api-survives-secret-rotation-while-the-old-native-password-is-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-api-survives-secret-rotation-while-the-old-native-password-is-refused"
GROUP = "cross-surface"
SERVICES = ["rds", "rds-data", "secretsmanager"]

_DB = "simparitydb"
_USER = "simparity"
#: Postgres's FATAL text for SQLSTATE 28P01 (invalid_password); psycopg carries no SQLSTATE for a
#: connection-time refusal, so the server's FATAL line is what the check asserts.
_PG_AUTH_FAILED = 'password authentication failed for user "{user}"'
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "data-api-secret-rotation-cross-surface"},
]
_POLL_INTERVAL_S = 10.0


def _poll(fn, pred, *, timeout_s, interval_s=_POLL_INTERVAL_S):
    """Poll fn() until pred(value); raises at the deadline naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last saw {val!r}")
        time.sleep(interval_s)
        val = fn()
    return val


def _cluster(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _retry_delete(delete, *gone_codes, timeout_s=900.0, interval_s=15.0, what=""):
    """Delete something: return on its not-found codes, retry while a dependency still holds it,
    and raise every other error (a failed delete raises)."""
    busy = ("DependencyViolation", "InvalidDBSubnetGroupStateFault")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _network(ctx, port):
    """A security group admitting only the in-VPC runner on *port* and a DB subnet group over the
    run's shared network's private subnets; the check never modifies the network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real rds data-api secret-rotation cross-surface",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real rds data-api secret-rotation cross-surface",
        SubnetIds=net.private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name), "DBSubnetGroupNotFoundFault",
        what=f"db subnet group {group_name}"))
    return group_name, sg_id


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True),
        "DBInstanceNotFound", timeout_s=1500.0, what=f"db instance {inst_id}")
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800, interval_s=15)


def _delete_cluster(rds, cluster_id):
    _retry_delete(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault", timeout_s=900.0, what=f"db cluster {cluster_id}")


def _secret_current(sm, secret_arn):
    """(VersionId, password) of the secret's AWSCURRENT version, parsed structurally."""
    resp = sm.get_secret_value(SecretId=secret_arn)
    doc = json.loads(resp["SecretString"])
    assert doc.get("username") == _USER, (
        f"the managed admin secret must name the admin user {_USER!r}; it holds {doc.get('username')!r}"
    )
    password = doc.get("password")
    assert isinstance(password, str) and password, (
        f"the managed admin secret carries no password: keys {sorted(doc)!r}"
    )
    return resp["VersionId"], password


def _wait_data_api_ready(ctx, resource_arn, secret_arn, timeout_s=600):
    """A trivial ExecuteStatement until the Data API accepts one; only start-up codes retry."""
    data = ctx.client("rds-data")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            data.execute_statement(resourceArn=resource_arn, secretArn=secret_arn, database=_DB, sql="SELECT 1")
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code not in (
                "DatabaseResumingException", "HttpEndpointNotEnabledException",
                "DatabaseNotFoundException", "ServiceUnavailableError", "DatabaseUnavailableException",
            ) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _data_api_select_1(ctx, resource_arn, secret_arn):
    """ExecuteStatement SELECT 1 through the Data API, using secret_arn; its scalar result."""
    resp = ctx.client("rds-data").execute_statement(
        resourceArn=resource_arn, secretArn=secret_arn, database=_DB, sql="SELECT 1",
    )
    return resp["records"][0][0]["longValue"]


def _native_connect(host, port, password, *, budget_s=600):
    """A native postgres session with *password*, retried only while the endpoint warms up; a
    refusal the server actually sent (not a connect-level transport failure) is returned at once."""
    import psycopg

    deadline = time.monotonic() + budget_s
    while True:
        try:
            conn = psycopg.connect(
                host=host, port=int(port), user=_USER, password=password, dbname=_DB,
                connect_timeout=20, sslmode="require", cursor_factory=psycopg.ClientCursor,
            )
            conn.autocommit = True
            return conn
        except ImportError:
            raise
        except psycopg.OperationalError as exc:
            if _PG_AUTH_FAILED.format(user=_USER) in str(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _native_select_1(conn):
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1")
        return cur.fetchone()[0]
    finally:
        cur.close()


def _login_refusal(host, port, password):
    """Attempt a login expected to FAIL; return the verbatim refusal text. Raises if it succeeds."""
    import psycopg

    try:
        conn = psycopg.connect(
            host=host, port=int(port), user=_USER, password=password, dbname=_DB,
            connect_timeout=20, sslmode="require", cursor_factory=psycopg.ClientCursor,
        )
    except ImportError:
        raise
    except psycopg.OperationalError as exc:
        return str(exc)
    conn.close()
    raise AssertionError(
        "the pre-rotation password was expected to be REFUSED but it still authenticates"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """After a caller-triggered RotateSecret on the RDS-managed admin secret, the Data API still
    authenticates through the same secret ARN and a native login with the rotated password
    succeeds, while a login with the pre-rotation password is refused (SQLSTATE 28P01).
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html
    """
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")

    subnet_group, sg_id = _network(ctx, 5432)
    cluster_id = ctx.unique_name("sim2real-behav-cl-")
    inst_id = f"{cluster_id}-i"
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DatabaseName=_DB,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cluster(rds, cluster_id))
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, DBClusterIdentifier=cluster_id, Engine="aurora-postgresql",
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    _poll(
        lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus"),
        lambda s: s == "available", timeout_s=1500,
    )
    cluster = _poll(
        lambda: _cluster(rds, cluster_id),
        lambda c: c is not None and c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=900,
    )
    resource_arn = cluster["DBClusterArn"]
    secret_arn = cluster["MasterUserSecret"]["SecretArn"]
    host, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster["Port"]))

    _wait_data_api_ready(ctx, resource_arn, secret_arn)
    before_api = _data_api_select_1(ctx, resource_arn, secret_arn)
    assert before_api == 1, f"the Data API with the managed secret ARN must work before rotation; got {before_api!r}"

    old_version_id, old_password = _secret_current(sm, secret_arn)
    held = _native_connect(host, port, old_password)
    try:
        before_native = _native_select_1(held)
        assert before_native == 1, (
            f"a native login with the pre-rotation password must work before the rotation, or "
            f"everything below is vacuous; SELECT 1 returned {before_native!r}"
        )
    finally:
        held.close()

    # --- the one thing that changes: a caller-triggered RotateSecret.
    rotated = sm.rotate_secret(SecretId=secret_arn)
    new_version_id = rotated["VersionId"]
    assert new_version_id != old_version_id, (
        f"RotateSecret on an rds-managed secret must mint a new version; got back the same id "
        f"{new_version_id!r}"
    )

    settled_version_id, new_password = _poll(
        lambda: _secret_current(sm, secret_arn),
        lambda pair: pair[0] != old_version_id,
        timeout_s=900, interval_s=10,
    )
    assert new_password != old_password, (
        f"the rotated AWSCURRENT version must carry a DIFFERENT password; version moved from "
        f"{old_version_id!r} to {settled_version_id!r} but the value is unchanged"
    )

    # --- (a) the Data API, pointed at the SAME secret ARN, still works after rotation.
    after_api = _data_api_select_1(ctx, resource_arn, secret_arn)
    assert after_api == 1, (
        f"the Data API with the SAME managed secret ARN must keep working after RotateSecret; "
        f"got {after_api!r}"
    )

    # --- (b) a native login with the NEW password succeeds, checked first so a transient
    # mid-rotation window cannot pass for the refusal below.
    fresh = _native_connect(host, port, new_password)
    try:
        after_native = _native_select_1(fresh)
        assert after_native == 1, (
            f"a native login with the rotated password must authenticate after RotateSecret; "
            f"SELECT 1 returned {after_native!r}"
        )
    finally:
        fresh.close()

    # --- (c) a native login with the PRE-rotation password is now refused, SQLSTATE 28P01.
    refusal = _login_refusal(host, port, old_password)
    expected = _PG_AUTH_FAILED.format(user=_USER)
    fatal = [line.split("FATAL:", 1)[1].strip() for line in refusal.splitlines() if "FATAL:" in line]
    assert fatal[:1] == [expected], (
        f"the pre-rotation password must be refused by the engine with the exact postgres FATAL "
        f"text for SQLSTATE 28P01 ({expected!r}); the refusal was {refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
