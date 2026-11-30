"""commit-transaction-with-non-json-secret-rejected-and-transaction-stays-open."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "commit-transaction-with-non-json-secret-rejected-and-transaction-stays-open"
GROUP = "transactions"
SERVICES = ["rds-data"]

# Cluster plus writer provisioning, and their deletion, each take several minutes.
_PROVISION_BUDGET_S = 1800

_DB = "ordersdb"
_TABLE = "pending_orders"
_NOT_JSON = "The secret retrieved isn't valid JSON."


def _gone_or_raise(undo, *absent_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return call


def _wait_for(ctx, what: str, probe, ceiling_s: float) -> None:
    """Poll ``probe`` until it is true, backing off from 2 s; raise when the budget runs out."""
    left = ctx.time_left()
    budget = min(ceiling_s, max(left - 60, left / 2)) if left is not None else ceiling_s
    deadline = time.monotonic() + budget
    pause = 2.0
    while not probe():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), status, err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _aurora(ctx) -> dict:
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on, writer ready, torn down after."""
    rds = ctx.client("rds")
    net = ctx.network()
    tag = [{"Key": "sim2real", "Value": CHECK}]
    group = ctx.unique_name("sim2real-orders-sng-")
    cluster = ctx.unique_name("sim2real-orders-")
    writer = f"{cluster}-w1"

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real orders non-JSON secret commit",
        SubnetIds=list(net.subnet_ids),
        Tags=tag,
    )
    ctx.on_cleanup(_gone_or_raise(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                                  "DBSubnetGroupNotFoundFault"))

    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster,
        Engine="aurora-postgresql",
        MasterUsername="ordersadmin",
        ManageMasterUserPassword=True,
        DatabaseName=_DB,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=tag,
    )["DBCluster"]

    def drop_cluster() -> None:
        rds.delete_db_cluster(DBClusterIdentifier=cluster, SkipFinalSnapshot=True,
                              DeleteAutomatedBackups=True)
        _wait_for(ctx, f"cluster {cluster} deletion", lambda: not _cluster_exists(rds, cluster), ceiling_s=900)

    ctx.on_cleanup(_gone_or_raise(drop_cluster, "DBClusterNotFoundFault"))

    rds.create_db_instance(
        DBInstanceIdentifier=writer,
        DBClusterIdentifier=cluster,
        DBInstanceClass="db.serverless",
        Engine="aurora-postgresql",
        PubliclyAccessible=False,
        Tags=tag,
    )

    def drop_writer() -> None:
        # A writer still being created refuses deletion; wait for it to settle first.
        _wait_for(ctx, f"writer {writer} settled",
                  lambda: _writer_status(rds, writer) not in ("creating", "backing-up"),
                  ceiling_s=1200)
        rds.delete_db_instance(DBInstanceIdentifier=writer)
        _wait_for(ctx, f"writer {writer} deletion", lambda: not _instance_exists(rds, writer), ceiling_s=1200)

    ctx.on_cleanup(_gone_or_raise(drop_writer, "DBInstanceNotFound"))

    _wait_for(ctx, f"writer {writer} available",
              lambda: _writer_status(rds, writer) == "available", ceiling_s=1500)
    _wait_for(ctx, f"cluster {cluster} available",
              lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0]
              ["Status"] == "available", ceiling_s=600)
    return {"resourceArn": created["DBClusterArn"],
            "secretArn": created["MasterUserSecret"]["SecretArn"]}


def _writer_status(rds, writer: str) -> str:
    return rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0]["DBInstanceStatus"]


def _cluster_exists(rds, cluster: str) -> bool:
    try:
        rds.describe_db_clusters(DBClusterIdentifier=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return False
        raise
    return True


def _instance_exists(rds, writer: str) -> bool:
    try:
        rds.describe_db_instances(DBInstanceIdentifier=writer)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CommitTransaction with a secret whose value is not JSON is refused with
    InvalidSecretException and commits nothing; the open transaction then commits with the
    cluster's own secret, and only then is its row visible outside it.
    """
    db = _aurora(ctx)
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    target = {"resourceArn": db["resourceArn"], "secretArn": db["secretArn"]}

    plain_name = ctx.unique_name("sim2real-orders-plain-")
    plain_arn = sm.create_secret(
        Name=plain_name,
        Description="sim2real plain-text value for a Data API commit",
        SecretString="orders-service credentials are not stored as JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_gone_or_raise(
        lambda: sm.delete_secret(SecretId=plain_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    def sql(statement: str, **extra):
        return data.execute_statement(database=_DB, sql=statement, **target, **extra)

    # The writer can report available before the Data API reaches it.
    attempts = 0
    while True:
        try:
            sql("SELECT 1")
            break
        except ClientError as exc:
            attempts += 1
            if exc.response["Error"]["Code"] != "DatabaseNotFoundException" or attempts >= 10:
                raise
            time.sleep(min(2 * 2 ** attempts, 30))

    sql(f"CREATE TABLE {_TABLE} (order_id integer PRIMARY KEY, item text NOT NULL)")

    def visible_ids() -> list:
        rows = sql(f"SELECT order_id FROM {_TABLE} ORDER BY order_id")["records"]
        return [r[0]["longValue"] for r in rows]

    txn = data.begin_transaction(database=_DB, **target)["transactionId"]
    sql(f"INSERT INTO {_TABLE} (order_id, item) VALUES (:id, :item)", transactionId=txn,
        parameters=[{"name": "id", "value": {"longValue": 41}},
                    {"name": "item", "value": {"stringValue": "lamp"}}])

    refused = _refusal(lambda: data.commit_transaction(
        resourceArn=db["resourceArn"], secretArn=plain_arn, transactionId=txn))
    assert refused == ("InvalidSecretException", 400, _NOT_JSON), (
        f"commit with a non-JSON secret: expected InvalidSecretException 400 {_NOT_JSON!r}, "
        f"got {refused!r}"
    )
    assert visible_ids() == [], f"a refused commit must make nothing visible; rows are {visible_ids()!r}"

    # The refusal left the transaction open: it still sees its own row and commits.
    own = sql(f"SELECT item FROM {_TABLE} WHERE order_id = 41", transactionId=txn)["records"]
    assert own == [[{"stringValue": "lamp"}]], f"the open transaction's own row: {own!r}"
    done = data.commit_transaction(transactionId=txn, **target)
    assert done["transactionStatus"] == "Transaction Committed", f"commit with the cluster secret: {done!r}"
    assert visible_ids() == [41], f"rows after the commit: {visible_ids()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
