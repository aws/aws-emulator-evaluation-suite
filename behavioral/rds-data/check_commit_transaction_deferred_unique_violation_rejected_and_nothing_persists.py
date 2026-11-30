"""commit-transaction-deferred-unique-violation-rejected-and-nothing-persists."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "commit-transaction-deferred-unique-violation-rejected-and-nothing-persists"
GROUP = "transactions"
SERVICES = ["rds-data"]

# Cluster plus writer provisioning, and their deletion, each take several minutes.
_PROVISION_BUDGET_S = 1800

_DB = "ledgerdb"
_TABLE = "ledger_entries"
_CONSTRAINT = "ledger_entry_once"
_DUP_MESSAGE = f'ERROR: duplicate key value violates unique constraint "{_CONSTRAINT}"; SQLState: 23505'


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
    group = ctx.unique_name("sim2real-ledger-sng-")
    cluster = ctx.unique_name("sim2real-ledger-")
    writer = f"{cluster}-w1"

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real ledger deferred constraint",
        SubnetIds=list(net.subnet_ids),
        Tags=tag,
    )
    ctx.on_cleanup(_gone_or_raise(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                                  "DBSubnetGroupNotFoundFault"))

    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster,
        Engine="aurora-postgresql",
        MasterUsername="ledgeradmin",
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


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A deferred unique constraint lets duplicate inserts through inside a transaction, and
    CommitTransaction is then refused with DatabaseErrorException naming the constraint; none of
    the transaction's rows persist, while a commit without the duplicate succeeds.
    """
    db = _aurora(ctx)
    data = ctx.client("rds-data")
    target = {"resourceArn": db["resourceArn"], "secretArn": db["secretArn"]}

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

    sql(f"CREATE TABLE {_TABLE} (entry_id integer NOT NULL, note text NOT NULL, "
        f"CONSTRAINT {_CONSTRAINT} UNIQUE (entry_id) DEFERRABLE INITIALLY DEFERRED)")

    def committed_ids() -> list:
        rows = sql(f"SELECT entry_id FROM {_TABLE} ORDER BY entry_id")["records"]
        return [r[0]["longValue"] for r in rows]

    def insert(entry_id: int, note: str, txn: str) -> None:
        sql(f"INSERT INTO {_TABLE} (entry_id, note) VALUES (:id, :note)", transactionId=txn,
            parameters=[{"name": "id", "value": {"longValue": entry_id}},
                        {"name": "note", "value": {"stringValue": note}}])

    # Positive control: distinct ids commit.
    first = data.begin_transaction(database=_DB, **target)["transactionId"]
    insert(1, "opening", first)
    insert(2, "second", first)
    done = data.commit_transaction(transactionId=first, **target)
    assert done["transactionStatus"] == "Transaction Committed", f"control commit: {done!r}"
    assert committed_ids() == [1, 2], f"control rows after commit: {committed_ids()!r}"

    # The duplicate passes each INSERT because the check is deferred to commit time.
    doomed = data.begin_transaction(database=_DB, **target)["transactionId"]
    insert(3, "original", doomed)
    insert(3, "duplicate", doomed)
    inside = sql(f"SELECT count(*) FROM {_TABLE} WHERE entry_id = 3",
                 transactionId=doomed)["records"][0][0]["longValue"]
    assert inside == 2, f"inside the transaction the two id-3 rows should both be visible, got {inside!r}"

    refused = _refusal(lambda: data.commit_transaction(transactionId=doomed, **target))
    assert refused == ("DatabaseErrorException", 400, _DUP_MESSAGE), (
        f"commit of a deferred duplicate: expected DatabaseErrorException 400 {_DUP_MESSAGE!r}, "
        f"got {refused!r}"
    )
    assert committed_ids() == [1, 2], f"a refused commit must persist nothing; rows are {committed_ids()!r}"

    # Restore: the same id without its duplicate commits.
    retry = data.begin_transaction(database=_DB, **target)["transactionId"]
    insert(3, "original", retry)
    again = data.commit_transaction(transactionId=retry, **target)
    assert again["transactionStatus"] == "Transaction Committed", f"corrected commit: {again!r}"
    assert committed_ids() == [1, 2, 3], f"rows after the corrected commit: {committed_ids()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
