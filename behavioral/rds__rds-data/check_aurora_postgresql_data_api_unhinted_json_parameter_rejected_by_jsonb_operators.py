"""aurora-postgresql-data-api-unhinted-json-parameter-rejected-by-jsonb-operators."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-data-api-unhinted-json-parameter-rejected-by-jsonb-operators"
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
    return time.monotonic() + max(cap_s, 1.0)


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
    name = ctx.unique_name("sim2real-pgjrej-")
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


def _refusal(call) -> tuple[str, int, str]:
    """The code, status and message ``call`` is refused with; an accepted call raises."""
    try:
        call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
    raise AssertionError("the statement was accepted, expected the engine to refuse it")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On aurora-postgresql a Data API parameter sent without the JSON typeHint is text, so ->> on
    it is refused and nothing is written; the same statement with the hint writes the row.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_SqlParameter.html
    """
    db = _launch(ctx)
    assert db["engine"] == _ENGINE, f"cluster engine {db['engine']!r}, expected {_ENGINE!r}"
    rdsdata = ctx.client("rds-data")
    table = ctx.unique_name("jrej_").replace("-", "_")
    # A value only this run can know, so no recorded answer can stand in for the engine.
    number = int(hashlib.sha256(table.encode()).hexdigest()[:6], 16) + 1000
    doc = json.dumps({"n": number})

    def run_sql(sql, params=()):
        return rdsdata.execute_statement(resourceArn=db["arn"], secretArn=db["secret"],
                                         database=_DB, sql=sql, parameters=list(params))

    def count():
        return run_sql(f"SELECT count(*) FROM {table}")["records"]

    run_sql(f"CREATE TABLE {table} (id int PRIMARY KEY, n int NOT NULL)")
    insert = f"INSERT INTO {table} (id, n) VALUES (:id, (:doc ->> 'n')::int)"
    hinted = {"name": "doc", "typeHint": "JSON", "value": {"stringValue": doc}}
    plain = {"name": "doc", "value": {"stringValue": doc}}

    run_sql(insert, [{"name": "id", "value": {"longValue": 1}}, hinted])
    assert count() == [[{"longValue": 1}]], f"the hinted insert left {count()!r} rows, expected 1"

    got = _refusal(lambda: run_sql(insert, [{"name": "id", "value": {"longValue": 2}}, plain]))
    # The engine counts the position in the statement it ran, where :id and :doc became $1 and $2.
    position = insert.replace(":id", "$1").replace(":doc", "$2").index("->>") + 1
    expected = ("DatabaseErrorException", 400,
                "ERROR: operator does not exist: text ->> unknown; Hint: No operator matches the "
                "given name and argument types. You might need to add explicit type casts.; "
                f"Position: {position}; SQLState: 42883")
    assert got == expected, f"the unhinted ->> was refused with {got!r}, expected {expected!r}"
    assert count() == [[{"longValue": 1}]], f"the refused insert left {count()!r} rows, expected 1"

    run_sql(insert, [{"name": "id", "value": {"longValue": 2}}, hinted])
    rows = run_sql(f"SELECT id, n FROM {table} ORDER BY id")["records"]
    want = [[{"longValue": 1}, {"longValue": number}], [{"longValue": 2}, {"longValue": number}]]
    assert rows == want, (
        f"after the hinted retry the table holds {rows!r}, expected ids 1 and 2 with n {number}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
