"""batch-execute-statement-failure-inside-a-transaction-rejected-and-the-transaction-survives."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-failure-inside-a-transaction-rejected-and-the-transaction-survives"
GROUP = "transactions"
SERVICES = ["rds", "rds-data", "secretsmanager"]

_DB = "ledger"
_ADMIN = "ledgeradmin"
_TAG = [{"Key": "sim2real", "Value": "rds-data-xsvc"}]

# Provisioning an Aurora Serverless v2 writer runs about ten minutes; deletes about as long.
_PROVISION_WAIT_S = 1500
_ENDPOINT_WAIT_S = 300
_DELETE_WAIT_S = 840


def _cap(ctx, cap_s):
    """cap_s, shortened to the runner's remaining time less a margin; never below 5 s."""
    left = ctx.time_left()
    return float(cap_s) if left is None else max(5.0, min(float(cap_s), left - 30.0))


def _until(read, ready, what, timeout_s):
    """Read until ready(value) holds, backing off from 2 s to 30 s; raise naming the last value."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    value = read()
    while not ready(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
        value = read()
    return value


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _refusal(fn):
    """(code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return _code(exc), exc.response.get("Error", {}).get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _member_status(rds, member_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=member_id)["DBInstances"]
    except ClientError as exc:
        if _code(exc) == "DBInstanceNotFound":
            return None
        raise
    return found[0]["DBInstanceStatus"]


def _cluster(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if _code(exc) == "DBClusterNotFoundFault":
            return None
        raise


def _drop_member(rds, member_id):
    """Delete the writer once it can be deleted, then wait until it is gone."""
    status = _until(lambda: _member_status(rds, member_id),
                    lambda s: s is None or s in ("available", "failed", "deleting",
                                                 "incompatible-parameters", "stopped"),
                    f"writer {member_id} deletable", _DELETE_WAIT_S)
    if status not in (None, "deleting"):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=member_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if _code(exc) != "DBInstanceNotFound":
                raise
    _until(lambda: _member_status(rds, member_id), lambda s: s is None,
           f"writer {member_id} deleted", _DELETE_WAIT_S)


def _drop_cluster(rds, cluster_id):
    """Delete the cluster with no final snapshot once its writer is gone, then wait for it."""
    cluster = _until(lambda: _cluster(rds, cluster_id),
                     lambda c: c is None or c["Status"] in ("available", "failed", "deleting",
                                                            "stopped", "inaccessible-encryption-credentials"),
                     f"cluster {cluster_id} deletable", _DELETE_WAIT_S)
    if cluster is not None and cluster["Status"] != "deleting":
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if _code(exc) != "DBClusterNotFoundFault":
                raise
    _until(lambda: _cluster(rds, cluster_id), lambda c: c is None,
           f"cluster {cluster_id} deleted", _DELETE_WAIT_S)


def _drop_subnet_group(rds, name):
    """Delete the subnet group; a cluster still releasing it answers InvalidDBSubnetGroupStateFault."""
    pause = 2.0
    for attempt in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code(exc) == "DBSubnetGroupNotFoundFault":
                return
            if _code(exc) != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _drop_secret(sm, arn):
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise


def _database(ctx, rds, sm, data):
    """An Aurora PostgreSQL Serverless v2 cluster at minimum capacity whose admin credentials live
    in a Secrets Manager secret this check creates. Returns (cluster_arn, secret_arn)."""
    password = sm.get_random_password(PasswordLength=32, ExcludePunctuation=True)["RandomPassword"]
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("dbcred-"),
        SecretString=json.dumps({"username": _ADMIN, "password": password}),
        Tags=_TAG,
    )["ARN"]
    ctx.on_cleanup(lambda a=secret_arn: _drop_secret(sm, a))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:dbcred-.+",
        secret_arn,
    ), f"CreateSecret returned an ARN of an unexpected shape: {secret_arn!r}"

    group = ctx.unique_name("sim2real-xsvc-dbsub-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real Data API",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda g=group: _drop_subnet_group(rds, g))

    versions = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default aurora-postgresql version in {ctx.region}: {versions!r}"
    cluster_id = ctx.unique_name("sim2real-xsvc-dbc-").lower()
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql",
        EngineVersion=versions[0]["EngineVersion"], MasterUsername=_ADMIN,
        MasterUserPassword=password, DatabaseName=_DB, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1, DeletionProtection=False, DBSubnetGroupName=group, Tags=_TAG,
    )
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(rds, c))
    member_id = ctx.unique_name("sim2real-xsvc-dbw-").lower()
    rds.create_db_instance(DBInstanceIdentifier=member_id, DBClusterIdentifier=cluster_id,
                           Engine="aurora-postgresql", DBInstanceClass="db.serverless", Tags=_TAG)
    ctx.on_cleanup(lambda m=member_id: _drop_member(rds, m))

    _until(lambda: _member_status(rds, member_id), lambda s: s == "available",
           f"writer {member_id} available", _cap(ctx, _PROVISION_WAIT_S))
    cluster = _until(lambda: _cluster(rds, cluster_id),
                     lambda c: c is not None and c["Status"] == "available",
                     f"cluster {cluster_id} available", _cap(ctx, _PROVISION_WAIT_S))
    assert cluster.get("HttpEndpointEnabled") is True, (
        f"EnableHttpEndpoint=True must leave HttpEndpointEnabled true; got {cluster.get('HttpEndpointEnabled')!r}")
    assert cluster.get("MasterUsername") == _ADMIN, (
        f"the cluster's admin user must be the secret's username {_ADMIN!r}; got {cluster.get('MasterUsername')!r}")
    cluster_arn = cluster["DBClusterArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:{re.escape(cluster_id)}", cluster_arn,
    ), f"DescribeDBClusters returned a DBClusterArn of an unexpected shape: {cluster_arn!r}"

    # The Data API can refuse the first statements on a new writer while its endpoint comes up.
    deadline = time.monotonic() + _cap(ctx, _ENDPOINT_WAIT_S)
    pause, last = 2.0, None
    for _ in range(10):
        try:
            data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                                   sql="SELECT 1")
            return cluster_arn, secret_arn
        except ClientError as exc:
            last = exc
            if _code(exc) not in ("BadRequestException", "DatabaseResumingException",
                                  "HttpEndpointNotEnabledException") or time.monotonic() >= deadline:
                break
        time.sleep(pause)
        pause = min(pause * 1.6, 45.0)
    raise AssertionError(f"the Data API never accepted SELECT 1 on the new cluster; last refusal {last!r}")


_TABLE = "accounts"
_DUP = ("DatabaseErrorException",
        f'ERROR: duplicate key value violates unique constraint "{_TABLE}_pkey"; SQLState: 23505')


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A transaction-bound BatchExecuteStatement whose last set violates the primary key is refused
    whole, leaving none of its rows, while the transaction keeps its earlier write and accepts more;
    RollbackTransaction then discards every write it made.
    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_BatchExecuteStatement.html"""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    cluster_arn, secret_arn = _database(ctx, rds, sm, data)
    common = {"resourceArn": cluster_arn, "secretArn": secret_arn, "database": _DB}

    def ids(**kw):
        out = data.execute_statement(sql=f"SELECT id FROM {_TABLE} ORDER BY id", **common, **kw)
        return [row[0]["longValue"] for row in out["records"]]

    def sets(values):
        return [[{"name": "id", "value": {"longValue": i}}] for i in values]

    insert = f"INSERT INTO {_TABLE} (id) VALUES (:id)"
    data.execute_statement(sql=f"CREATE TABLE {_TABLE} (id int PRIMARY KEY)", **common)
    data.execute_statement(sql=f"INSERT INTO {_TABLE} (id) VALUES (1)", **common)

    txn = data.begin_transaction(**common)["transactionId"]
    assert isinstance(txn, str) and 0 < len(txn) <= 192, f"BeginTransaction returned transactionId {txn!r}"
    data.execute_statement(sql=f"INSERT INTO {_TABLE} (id) VALUES (10)", transactionId=txn, **common)
    seen = ids(transactionId=txn)
    assert seen == [1, 10], f"the transaction must see its own write beside the seed; read {seen!r}"

    failed = _refusal(lambda: data.batch_execute_statement(
        sql=insert, parameterSets=sets([11, 12, 1]), transactionId=txn, **common))
    assert failed == _DUP, f"the batch repeating id 1 must be refused with {_DUP!r}; got {failed!r}"
    survived = ids(transactionId=txn)
    assert survived == [1, 10], (
        f"the refused batch must leave none of ids 11 and 12 and keep the transaction's write; read {survived!r}")
    more = data.batch_execute_statement(sql=insert, parameterSets=sets([20, 21]), transactionId=txn, **common)
    assert len(more["updateResults"]) == 2, f"the transaction must accept a later batch; got {more['updateResults']!r}"
    grown = ids(transactionId=txn)
    assert grown == [1, 10, 20, 21], f"the transaction must read its later batch; read {grown!r}"
    outside = ids()
    assert outside == [1], f"nothing the open transaction wrote may be visible outside it; read {outside!r}"

    rolled = data.rollback_transaction(resourceArn=cluster_arn, secretArn=secret_arn, transactionId=txn)
    assert rolled["transactionStatus"] == "Rollback complete", (
        f"RollbackTransaction must report 'Rollback complete'; got {rolled['transactionStatus']!r}")
    kept = ids()
    assert kept == [1], f"the rollback must discard ids 10, 20 and 21 and keep the seed; read {kept!r}"

    clean = data.batch_execute_statement(sql=insert, parameterSets=sets([11, 12]), **common)
    assert len(clean["updateResults"]) == 2, f"the batch without the duplicate must succeed; got {clean['updateResults']!r}"
    final = ids()
    assert final == [1, 11, 12], f"the autocommitted batch must add ids 11 and 12; read {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
