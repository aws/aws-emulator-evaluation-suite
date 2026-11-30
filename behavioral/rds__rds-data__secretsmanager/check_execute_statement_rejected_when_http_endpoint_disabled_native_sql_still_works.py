"""execute-statement-rejected-when-http-endpoint-disabled-native-sql-still-works."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-rejected-when-http-endpoint-disabled-native-sql-still-works"
GROUP = "overly-permissive"
SERVICES = ["rds", "rds-data", "secretsmanager"]

# One Aurora PostgreSQL Serverless v2 cluster (0.5 ACU floor) created with the Data API OFF and a
# writer in the shared network's private subnets, reached only from the in-VPC runner on 5432.
# The admin-user password is managed by RDS in Secrets Manager; the native session reads it from
# there.

_DB = "simparitydb"
_USER = "simparity"
_PORT = 5432
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "rds-data-http-endpoint-disabled"},
]


def _wait_until(probe, predicate, *, timeout_s, interval_s=15.0, desc="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{desc} never met within {timeout_s}s; last observed {last!r}")
        time.sleep(interval_s)


def _refusal(fn):
    """The botocore Error dict (Code, Message) fn() raised. An unexpected SUCCESS raises
    AssertionError: a target that ACCEPTS a call real AWS refuses must fail loudly, not as a
    code mismatch against a falsy sentinel."""
    try:
        resp = fn()
    except ClientError as err:
        return err.response.get("Error", {})
    raise AssertionError(f"the call was ACCEPTED and returned {resp!r}")


def _provision(ctx):
    """Create one Aurora PostgreSQL cluster and writer with the Data API disabled, in the shared
    network's private subnets, admitting only the in-VPC runner on 5432."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    base = ctx.unique_name("sim2real-behav-httpep-")
    subnet_group = f"{base}-subnets"
    sg_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real http endpoint disabled",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    cluster_id = f"{base}-c"
    instance_id = f"{cluster_id}-i"
    db = {"clusterId": cluster_id, "instanceId": instance_id}
    ctx.on_cleanup(lambda: _delete_cluster(rds, ec2, db, subnet_group, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(_PORT)],
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real http endpoint disabled",
        SubnetIds=network.private_subnet_ids,
        Tags=_TAGS,
    )
    db["resourceArn"] = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DatabaseName=_DB,
        MasterUsername=_USER,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=False,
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
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda status: status == "available",
        timeout_s=1500,
        desc=f"instance {instance_id} available",
    )
    cluster = _wait_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        timeout_s=600,
        desc=f"cluster {cluster_id} available with an active secret",
    )
    assert cluster["HttpEndpointEnabled"] is False, (
        f"a cluster created with EnableHttpEndpoint=False must report HttpEndpointEnabled=False; "
        f"got {cluster['HttpEndpointEnabled']!r}"
    )
    db["secretArn"] = cluster["MasterUserSecret"]["SecretArn"]
    db["host"], db["port"] = ctx.endpoint_host(cluster["Endpoint"], int(cluster["Port"]))
    return db


def _connect(db, password, *, budget_s=180):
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
                    f"no native session on the writer endpoint within {budget_s}s: "
                    f"{type(exc).__name__}: {exc}"
                ) from exc
            time.sleep(2)


def _delete_cluster(rds, ec2, db, subnet_group_name, sg_id):
    """Delete the writer, then the cluster (no final snapshot; the managed admin-user secret
    goes with it), wait for its network interface to detach, then delete the subnet group and
    the security group. Every step runs even if an earlier one fails; the teardown then raises
    naming each step that failed."""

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
                ids = [e["NetworkInterfaceId"] for e in enis]
                raise TimeoutError(f"{ids} still attached after {timeout_s}s")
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
        (f"network interfaces in {sg_id}", lambda: _enis_detached(180)),
        (f"subnet group {subnet_group_name}", lambda: _gone(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
            lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 90,
        )),
        (f"security group {sg_id}", lambda: _gone(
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
        raise RuntimeError(f"http-endpoint-disabled teardown failed: {'; '.join(failures)}")


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
    "net:private", "plane:data",
)
def run(ctx) -> None:
    """ExecuteStatement on a cluster created with the Data API disabled fails with
    HttpEndpointNotEnabledException, while a native session on the same cluster succeeds.
    """
    db = _provision(ctx)
    rdsdata = ctx.client("rds-data")

    error = _refusal(
        lambda: rdsdata.execute_statement(
            resourceArn=db["resourceArn"], secretArn=db["secretArn"], database=_DB, sql="SELECT 1",
        )
    )
    assert error.get("Code") == "HttpEndpointNotEnabledException", (
        f"expected HttpEndpointNotEnabledException, got {error!r}"
    )
    assert error.get("Message") == f"HttpEndpoint is not enabled for resource {db['resourceArn']}.", (
        f"unexpected refusal message: {error.get('Message')!r}"
    )

    # Positive control: the cluster itself is not broken -- a native session on the same writer
    # still succeeds, so the rejection above tracks only the Data API feature flag.
    secret = ctx.client("secretsmanager").get_secret_value(SecretId=db["secretArn"])
    password = json.loads(secret["SecretString"])["password"]
    conn = _connect(db, password)
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1")
        got = cur.fetchone()[0]
        cur.close()
    finally:
        conn.close()
    assert got == 1, f"positive control native SELECT 1 should return 1, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
