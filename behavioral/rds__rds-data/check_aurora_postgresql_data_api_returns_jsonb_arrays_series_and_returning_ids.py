"""aurora-postgresql-data-api-returns-jsonb-arrays-series-and-returning-ids."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-data-api-returns-jsonb-arrays-series-and-returning-ids"
GROUP = "engine-semantics"
SERVICES = ["rds", "rds-data"]

_ENGINE = "aurora-postgresql"
_DB = "enginecheck"
# Answers ExecuteStatement gives while a new writer is still coming up.
_NOT_READY = {
    "DatabaseResumingException",
    "DatabaseUnavailableException",
    "HttpEndpointNotEnabledException",
    "DatabaseNotFoundException",
}


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline of ``cap_s`` seconds, never past what the runner leaves the check."""
    left = ctx.time_left()
    if left is not None:
        cap_s = min(cap_s, left - 30)
    return time.monotonic() + max(cap_s, 0)


def _await(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)`` holds, backing off from 2 s; raise naming the last value."""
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
    """Read until ``read`` raises ``gone_code``; any other error raises at once."""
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
    """A teardown running ``undo()`` that tolerates only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _drop_group(ctx, ec2, group_id: str) -> None:
    """Delete the group once the writer's network interfaces have left it."""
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
    """This check's own Serverless v2 cluster with the HTTP endpoint on and one writer, ready."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    rdsdata = ctx.client("rds-data")
    net = ctx.network()
    name = ctx.unique_name("sim2real-pgjson-")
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
    """On aurora-postgresql the Data API binds a JSON-hinted parameter as jsonb, not text, round trips
    it through a jsonb column, returns int arrays as longValues, series as rows and RETURNING ids.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_SqlParameter.html
    """
    db = _launch(ctx)
    assert db["engine"] == _ENGINE, f"cluster engine {db['engine']!r}, expected {_ENGINE!r}"
    rdsdata = ctx.client("rds-data")
    table = ctx.unique_name("docs_").replace("-", "_")

    def run_sql(sql, params=()):
        return rdsdata.execute_statement(resourceArn=db["arn"], secretArn=db["secret"],
                                         database=_DB, sql=sql, parameters=list(params))

    run_sql(f"CREATE TABLE {table} (id serial PRIMARY KEY, doc jsonb NOT NULL)")
    documents = [{"a": {"b": 2}}, {"a": {"b": 7}, "tag": "second"}]
    ids = []
    for doc in documents:
        out = run_sql(f"INSERT INTO {table} (doc) VALUES (:doc) RETURNING id", [
            {"name": "doc", "typeHint": "JSON", "value": {"stringValue": json.dumps(doc)}},
        ])
        assert len(out["records"]) == 1 and set(out["records"][0][0]) == {"longValue"}, (
            f"INSERT ... RETURNING id returned {out['records']!r}, expected one longValue"
        )
        ids.append(out["records"][0][0]["longValue"])
    assert ids == [1, 2], f"a fresh serial column handed out {ids!r}, expected [1, 2]"

    for row_id, doc in zip(ids, documents):
        out = run_sql(f"SELECT doc, pg_typeof(doc)::text, doc #>> '{{a,b}}' FROM {table} "
                      "WHERE id = :id", [{"name": "id", "value": {"longValue": row_id}}])
        assert len(out["records"]) == 1, f"row {row_id} read back {out['records']!r}"
        stored, kind, leaf = out["records"][0]
        assert json.loads(stored["stringValue"]) == doc, (
            f"row {row_id} holds {stored!r}, expected the document {doc!r}"
        )
        assert kind == {"stringValue": "jsonb"}, f"row {row_id} doc type read {kind!r}, not jsonb"
        assert leaf == {"stringValue": str(doc["a"]["b"])}, (
            f"row {row_id} path a,b read {leaf!r}, expected stringValue {str(doc['a']['b'])!r}"
        )

    probe = json.dumps(documents[1])
    hinted = run_sql("SELECT pg_typeof(:doc)::text, :doc #>> '{a,b}'", [
        {"name": "doc", "typeHint": "JSON", "value": {"stringValue": probe}},
    ])["records"]
    assert hinted == [[{"stringValue": "jsonb"}, {"stringValue": "7"}]], (
        f"a JSON-hinted parameter read {hinted!r}, expected type jsonb and path a,b '7'"
    )
    plain = run_sql("SELECT pg_typeof(:doc)::text", [
        {"name": "doc", "value": {"stringValue": probe}},
    ])["records"]
    assert plain == [[{"stringValue": "text"}]], (
        f"the same parameter without a typeHint read {plain!r}, expected type text"
    )

    literal = run_sql("""SELECT '{"a":{"b":2}}'::jsonb #>> '{a,b}'""")["records"]
    assert literal == [[{"stringValue": "2"}]], f"jsonb #>> on a literal read {literal!r}"

    array = run_sql("SELECT ARRAY[1,2,3]")["records"]
    assert array == [[{"arrayValue": {"longValues": [1, 2, 3]}}]], (
        f"SELECT ARRAY[1,2,3] returned {array!r}, expected an arrayValue of longValues [1, 2, 3]"
    )

    series = run_sql("SELECT g FROM generate_series(1, 3) AS g ORDER BY g")["records"]
    assert series == [[{"longValue": 1}], [{"longValue": 2}], [{"longValue": 3}]], (
        f"generate_series(1, 3) returned {series!r}, expected three rows 1, 2, 3"
    )

    count = run_sql(f"SELECT count(*) FROM {table}")["records"]
    assert count == [[{"longValue": 2}]], f"the table counts {count!r}, expected the 2 inserts"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
