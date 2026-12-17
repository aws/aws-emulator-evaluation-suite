"""aurora-postgresql-data-api-types-jsonb-operator-results-as-jsonb-and-text."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-data-api-types-jsonb-operator-results-as-jsonb-and-text"
GROUP = "engine-semantics"
SERVICES = ["rds", "rds-data"]

_ENGINE = "aurora-postgresql"
_DB = "enginecheck"
# Errors the Data API returns until a freshly created writer accepts statements.
_NOT_READY = {
    "DatabaseResumingException",
    "DatabaseUnavailableException",
    "HttpEndpointNotEnabledException",
    "DatabaseNotFoundException",
}


def _deadline(ctx, cap_s: float) -> float:
    """When to stop waiting: ``cap_s`` from now, cut short to leave the check time to tear down."""
    left = ctx.time_left()
    if left is not None:
        cap_s = min(cap_s, left - 30)
    return time.monotonic() + max(cap_s, 1.0)


def _await(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` with doubling pauses until ``done`` accepts a value; fail with the last one."""
    end = _deadline(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _await_gone(ctx, read, gone_code: str, what: str, cap_s: float) -> None:
    """Poll until ``read`` answers ``gone_code``; an unexpected error ends the wait at once."""
    def absent():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == gone_code:
                return True
            raise
        return False

    _await(ctx, absent, bool, f"{what} deleted", cap_s)


def _quiet(undo, *gone_codes: str):
    """Wrap ``undo`` for cleanup: an already-deleted resource is fine, any other error surfaces."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _drop_group(ctx, ec2, group_id: str) -> None:
    """Retry deleting the security group until the database ENIs that pin it are gone."""
    def attempt():
        try:
            ec2.delete_security_group(GroupId=group_id)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return True
            if code == "DependencyViolation":
                return False
            raise
        return True

    _await(ctx, attempt, bool, f"security group {group_id} deletable", 600)


def _stop_instance(ctx, rds, instance_id: str) -> None:
    _quiet(lambda: rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True),
           "DBInstanceNotFound")()
    _await_gone(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
                "DBInstanceNotFound", f"instance {instance_id}", 1200)


def _stop_cluster(ctx, rds, cluster_id: str) -> None:
    _quiet(lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
           "DBClusterNotFoundFault")()
    _await_gone(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
                "DBClusterNotFoundFault", f"cluster {cluster_id}", 900)


def _launch(ctx) -> dict:
    """Create a Serverless v2 cluster with the Data API on and one writer; return once ready."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    rdsdata = ctx.client("rds-data")
    net = ctx.network()
    name = ctx.unique_name("sim2real-pgjop-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    group_id = ec2.create_security_group(
        GroupName=f"{name}-sg", Description="sim2real data api engine check, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ctx, ec2, group_id))

    subnets = f"{name}-net"
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real data api engine check",
        SubnetIds=net.subnet_ids, Tags=labels,
    )
    ctx.on_cleanup(_quiet(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                          "DBSubnetGroupNotFoundFault"))

    cluster_id = f"{name}-db"
    cluster_arn = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine=_ENGINE, DatabaseName=_DB,
        MasterUsername="engineadmin", ManageMasterUserPassword=True, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[group_id], StorageEncrypted=True,
        DeletionProtection=False, BackupRetentionPeriod=1, Tags=labels,
    )["DBCluster"]["DBClusterArn"]
    ctx.on_cleanup(lambda: _stop_cluster(ctx, rds, cluster_id), holds_earlier=True)

    instance_id = f"{name}-w"
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id, Engine=_ENGINE,
        DBInstanceClass="db.serverless", PubliclyAccessible=False, Tags=labels,
    )
    ctx.on_cleanup(lambda: _stop_instance(ctx, rds, instance_id), holds_earlier=True)

    _await(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)
           ["DBInstances"][0]["DBInstanceStatus"], lambda s: s == "available",
           f"writer {instance_id} available", 1500)
    cluster = _await(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
                     ["DBClusters"][0], lambda c: c["Status"] == "available"
                     and "MasterUserSecret" in c, f"cluster {cluster_id} available", 600)
    db = {"arn": cluster_arn, "secret": cluster["MasterUserSecret"]["SecretArn"],
          "engine": cluster["Engine"], "version": cluster["EngineVersion"]}

    def answers():
        try:
            rdsdata.execute_statement(resourceArn=db["arn"], secretArn=db["secret"],
                                      database=_DB, sql="SELECT 1")
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _NOT_READY:
                return exc.response["Error"]["Code"]
            raise
        return "ready"

    _await(ctx, answers, lambda s: s == "ready", "the Data API answering SELECT 1", 420)
    return db


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On aurora-postgresql the Data API returns jsonb -> results as JSON text typed jsonb and
    ->> results as plain text typed text: a number read with ->> is a string, a missing key null.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_ColumnMetadata.html
    """
    db = _launch(ctx)
    assert db["engine"] == _ENGINE, f"cluster engine {db['engine']!r}, expected {_ENGINE!r}"
    rdsdata = ctx.client("rds-data")
    table = ctx.unique_name("jops_").replace("-", "_")
    # Values only this run can know, so no recorded answer can stand in for the engine.
    number = int(hashlib.sha256(table.encode()).hexdigest()[:6], 16) + 1000
    word = f"w{number}"
    doc = {"n": number, "s": word, "o": {"k": number + 1}}

    def run_sql(sql, params=(), **kw):
        return rdsdata.execute_statement(resourceArn=db["arn"], secretArn=db["secret"],
                                         database=_DB, sql=sql, parameters=list(params), **kw)

    run_sql(f"CREATE TABLE {table} (id int PRIMARY KEY, doc jsonb NOT NULL)")
    run_sql(f"INSERT INTO {table} (id, doc) VALUES (1, :doc)", [
        {"name": "doc", "typeHint": "JSON", "value": {"stringValue": json.dumps(doc)}},
    ])

    out = run_sql(
        "SELECT doc -> 'n' AS jn, doc ->> 'n' AS tn, doc -> 's' AS js, doc ->> 's' AS ts, "
        f"doc -> 'o' AS jo, doc ->> 'missing' AS tm FROM {table} WHERE id = 1",
        includeResultMetadata=True,
    )
    assert len(out["records"]) == 1, f"the row read back {out['records']!r}, expected one row"
    row = dict(zip([c["name"] for c in out["columnMetadata"]], out["records"][0]))
    jo = row.pop("jo")
    assert set(jo) == {"stringValue"} and json.loads(jo["stringValue"]) == doc["o"], (
        f"doc -> 'o' read {jo!r}, expected the JSON text of {doc['o']!r}"
    )
    expected = {
        "jn": {"stringValue": str(number)},
        "tn": {"stringValue": str(number)},
        "js": {"stringValue": json.dumps(word)},
        "ts": {"stringValue": word},
        "tm": {"isNull": True},
    }
    assert row == expected, f"the operator results read {row!r}, expected {expected!r}"

    meta = {c["name"]: (c["typeName"], c["type"]) for c in out["columnMetadata"]}
    expected_meta = {
        "jn": ("jsonb", 1111), "tn": ("text", 12), "js": ("jsonb", 1111), "ts": ("text", 12),
        "jo": ("jsonb", 1111), "tm": ("text", 12),
    }
    assert meta == expected_meta, (
        f"the result columns are typed {meta!r}, expected {expected_meta!r}"
    )

    kinds = run_sql(f"SELECT pg_typeof(doc -> 'n')::text, pg_typeof(doc ->> 'n')::text FROM {table} "
                    "WHERE id = 1")["records"]
    assert kinds == [[{"stringValue": "jsonb"}, {"stringValue": "text"}]], (
        f"the engine names the operator result types {kinds!r}, expected jsonb and text"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
