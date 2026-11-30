"""commit-transaction-with-absent-secret-rejected-and-transaction-still-commits."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "commit-transaction-with-absent-secret-rejected-and-transaction-still-commits"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB = "appdb"
_ADMIN = "appadmin"
_TAGS = [{"Key": "sim2real", "Value": "rds-data-transactions"}]
_INSTANCE_WAIT_S = 1200
_CLUSTER_WAIT_S = 900
_DELETE_WAIT_S = 780


def _wait_for(read, done, *, budget_s, what):
    """Re-read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _code_of(exc):
    return exc.response["Error"]["Code"]


def _cluster_or_none(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if _code_of(exc) == "DBClusterNotFoundFault":
            return None
        raise


def _instance_or_none(rds, instance_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    except ClientError as exc:
        if _code_of(exc) == "DBInstanceNotFound":
            return None
        raise


def _subnet_group(ctx, rds):
    """A DB subnet group over the run's network; its delete retries while a cluster still holds it."""
    name = ctx.unique_name("sim2real-rdsd-sg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real data api transactions",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )

    def drop(name=name):
        for attempt in range(10):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                if _code_of(exc) == "DBSubnetGroupNotFoundFault":
                    return
                if _code_of(exc) != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 30))

    ctx.on_cleanup(drop)
    return name


def _create_cluster(ctx, rds):
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on and an RDS-managed secret."""
    version = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    group = _subnet_group(ctx, rds)
    cluster_id = ctx.unique_name("sim2real-rdsd-cl-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        EngineVersion=version,
        DatabaseName=_DB,
        MasterUsername=_ADMIN,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=_TAGS,
    )

    def drop_cluster(cluster_id=cluster_id):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if _code_of(exc) != "DBClusterNotFoundFault":
                raise
        _wait_for(lambda: _cluster_or_none(rds, cluster_id), lambda c: c is None,
                  budget_s=_DELETE_WAIT_S, what=f"deletion of cluster {cluster_id}")

    ctx.on_cleanup(drop_cluster)
    cluster = _wait_for(
        lambda: _cluster_or_none(rds, cluster_id),
        lambda c: c is not None and c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        budget_s=_CLUSTER_WAIT_S, what=f"cluster {cluster_id} available with an active secret",
    )
    return cluster_id, cluster["DBClusterArn"], cluster["MasterUserSecret"]["SecretArn"]


def _add_writer(ctx, rds, cluster_id):
    """One db.serverless writer in the cluster, deleted (and waited out) before the cluster."""
    instance_id = ctx.unique_name("sim2real-rdsd-in-")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        Tags=_TAGS,
    )

    def drop_instance(instance_id=instance_id):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if _code_of(exc) != "DBInstanceNotFound":
                raise
        _wait_for(lambda: _instance_or_none(rds, instance_id), lambda i: i is None,
                  budget_s=_DELETE_WAIT_S, what=f"deletion of instance {instance_id}")

    ctx.on_cleanup(drop_instance)
    _wait_for(lambda: _instance_or_none(rds, instance_id),
              lambda i: i is not None and i["DBInstanceStatus"] == "available",
              budget_s=_INSTANCE_WAIT_S, what=f"instance {instance_id} available")


def _first_statement(data, cluster_arn, secret_arn):
    """Run SELECT 1 once the Data API serves the new writer; at most ten bounded attempts."""
    last = None
    for attempt in range(10):
        try:
            return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                          database=_DB, sql="SELECT 1")
        except ClientError as exc:
            last = exc
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"the Data API never ran SELECT 1 on the new writer; last answer {last!r}")


def _refused(call):
    """The ClientError call() raised; an accepted call fails the check with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was accepted and returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CommitTransaction naming a secret that does not exist is refused with SecretsErrorException,
    commits nothing, and leaves the transaction open: the same commit with the cluster's own secret
    then succeeds and the row becomes visible outside the transaction.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_CommitTransaction.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    cluster_id, cluster_arn, secret_arn = _create_cluster(ctx, rds)
    _add_writer(ctx, rds, cluster_id)
    _first_statement(data, cluster_arn, secret_arn)

    def sql(statement, **extra):
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                      database=_DB, sql=statement, **extra)

    def rows_seen(**extra):
        return sql("SELECT count(*) FROM orders", **extra)["records"][0][0]["longValue"]

    sql("CREATE TABLE orders (id int PRIMARY KEY, item text NOT NULL)")
    txn = data.begin_transaction(resourceArn=cluster_arn, secretArn=secret_arn,
                                 database=_DB)["transactionId"]
    sql("INSERT INTO orders (id, item) VALUES (7, 'lamp')", transactionId=txn)
    inside = rows_seen(transactionId=txn)
    assert inside == 1, f"the open transaction must see its own insert; it counts {inside!r} rows"

    # Well-formed, in this account and Region, and never created.
    missing = (f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
               f"{ctx.unique_name('sim2real-rdsd-nosecret-')}-AbCdEf")
    exc = _refused(lambda: data.commit_transaction(resourceArn=cluster_arn, secretArn=missing,
                                                   transactionId=txn))
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert got == ("SecretsErrorException", f"The secret {missing} wasn't found."), (
        f"a commit naming an absent secret must be SecretsErrorException quoting that ARN; got {got!r}"
    )
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"SecretsErrorException is modelled as HTTP 400; got {status!r}"

    outside = rows_seen()
    assert outside == 0, f"the refused commit must commit nothing; outside it {outside!r} rows show"

    done = data.commit_transaction(resourceArn=cluster_arn, secretArn=secret_arn,
                                   transactionId=txn)
    assert done["transactionStatus"] == "Transaction Committed", (
        f"the transaction must still be open and commit with the cluster's secret; got {done!r}"
    )
    committed = sql("SELECT id, item FROM orders")["records"]
    assert committed == [[{"longValue": 7}, {"stringValue": "lamp"}]], (
        f"after the commit the row must be readable outside the transaction; got {committed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
