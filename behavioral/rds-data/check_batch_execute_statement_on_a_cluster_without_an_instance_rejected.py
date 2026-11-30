"""batch-execute-statement-on-a-cluster-without-an-instance-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-on-a-cluster-without-an-instance-rejected"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB = "ledger"
_ADMIN = "ledgeradmin"
_TABLE = "entries"
_INSERT = f"INSERT INTO {_TABLE} (id, label) VALUES (:id, :label)"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
# Bounds on the provisioning and teardown waits below; they make up the check's deadline.
_CLUSTER_WAIT_S = 900
_WRITER_WAIT_S = 1200
_DELETE_WAIT_S = 1200


def _await(read, done, what, budget_s):
    """Re-read until done(value), backing off from 2 s; raise naming what never arrived."""
    end = time.monotonic() + budget_s
    gap = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 20.0)


def _cluster(rds, ident):
    """The cluster's description, or None once it is gone."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, ident):
    """The instance's description, or None once it is gone."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _retry_while_busy(call, busy, gone):
    """Run a delete, waiting out a resource state that refuses it; a not-found means done."""
    gap = 2.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 9:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 60.0)


def _remove_instance(rds, ident):
    _retry_while_busy(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True),
        "InvalidDBInstanceState", "DBInstanceNotFound")
    _await(lambda: _instance(rds, ident), lambda v: v is None, f"deletion of {ident}",
           _DELETE_WAIT_S)


def _remove_cluster(rds, ident):
    _retry_while_busy(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        "InvalidDBClusterStateFault", "DBClusterNotFoundFault")
    _await(lambda: _cluster(rds, ident), lambda v: v is None, f"deletion of {ident}",
           _DELETE_WAIT_S)


def _remove_subnet_group(rds, name):
    _retry_while_busy(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                      "InvalidDBSubnetGroupStateFault", "DBSubnetGroupNotFoundFault")


def _rows(ids):
    return [[{"name": "id", "value": {"longValue": i}},
             {"name": "label", "value": {"stringValue": f"row-{i}"}}] for i in ids]


def _refusal(call):
    """The ClientError call() raised; an accepted call fails the check with its response."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted, answering {resp!r}")


def _first_answer(data, cluster_arn, secret_arn):
    """The Data API's first successful statement on a new writer, retried while it warms."""
    gap = 2.0
    for attempt in range(10):
        try:
            return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                          database=_DB, sql="SELECT 1")
        except ClientError as exc:
            if exc.response["ResponseMetadata"]["HTTPStatusCode"] >= 500 or attempt == 9:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 30.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch on a Data API cluster that has no DB instance is refused with
    DatabaseNotFoundException; once a writer joins, the identical batch inserts every set.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_BatchExecuteStatement.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")

    group = ctx.unique_name("sim2real-ledger-net-")
    rds.create_db_subnet_group(DBSubnetGroupName=group,
                               DBSubnetGroupDescription="sim2real ledger subnets",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, group))

    version = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True)["DBEngineVersions"][0]["EngineVersion"]
    cluster_id = ctx.unique_name("sim2real-ledger-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql", EngineVersion=version,
        MasterUsername=_ADMIN, ManageMasterUserPassword=True, DatabaseName=_DB,
        EnableHttpEndpoint=True, DBSubnetGroupName=group, DeletionProtection=False,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1, Tags=_TAGS)
    ctx.on_cleanup(lambda: _remove_cluster(rds, cluster_id))

    cluster = _await(
        lambda: _cluster(rds, cluster_id),
        lambda c: c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        "an available cluster with an active managed secret", _CLUSTER_WAIT_S)
    assert cluster["HttpEndpointEnabled"] is True, (
        f"the cluster was created with the Data API on; HttpEndpointEnabled is "
        f"{cluster['HttpEndpointEnabled']!r}")
    assert cluster["DBClusterMembers"] == [], (
        f"no instance was added, yet the cluster lists {len(cluster['DBClusterMembers'])} members")
    cluster_arn = cluster["DBClusterArn"]
    secret_arn = cluster["MasterUserSecret"]["SecretArn"]

    def batch():
        return data.batch_execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                            database=_DB, sql=_INSERT,
                                            parameterSets=_rows([1, 2]))

    code, message = _refusal(batch)
    assert code == "DatabaseNotFoundException", (
        f"a batch on a cluster with no instance must be refused as DatabaseNotFoundException; "
        f"got {code!r} ({message!r})")
    assert (message.startswith("Cannot find DBInstance in DBCluster ")
            and message.endswith(f"{cluster_arn}.")), (
        f"the refusal must say the cluster, named by its ARN, has no DB instance; "
        f"got {message!r}")

    writer_id = ctx.unique_name("sim2real-ledger-w-")
    rds.create_db_instance(DBInstanceIdentifier=writer_id, DBClusterIdentifier=cluster_id,
                           Engine="aurora-postgresql", DBInstanceClass="db.serverless",
                           Tags=_TAGS)
    ctx.on_cleanup(lambda: _remove_instance(rds, writer_id))
    _await(lambda: _instance(rds, writer_id), lambda i: i["DBInstanceStatus"] == "available",
           f"writer {writer_id} available", _WRITER_WAIT_S)

    warm = _first_answer(data, cluster_arn, secret_arn)
    assert warm["records"] == [[{"longValue": 1}]], f"SELECT 1 answered {warm['records']!r}"
    data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                           sql=f"CREATE TABLE {_TABLE} (id bigint PRIMARY KEY, label text)")

    done = batch()
    assert len(done["updateResults"]) == 2, (
        f"the restored batch must answer one update result per parameter set; got "
        f"{done['updateResults']!r}")
    stored = data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                                    sql=f"SELECT id, label FROM {_TABLE} ORDER BY id")["records"]
    assert stored == [[{"longValue": 1}, {"stringValue": "row-1"}],
                      [{"longValue": 2}, {"stringValue": "row-2"}]], (
        f"the table must hold exactly the two rows of the accepted batch; got {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
