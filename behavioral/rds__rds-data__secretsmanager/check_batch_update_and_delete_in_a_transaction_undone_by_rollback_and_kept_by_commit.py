"""batch-update-and-delete-in-a-transaction-undone-by-rollback-and-kept-by-commit."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-and-delete-in-a-transaction-undone-by-rollback-and-kept-by-commit"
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


_TABLE = "stock"
_SEED = {1: 10, 2: 20, 3: 30, 4: 40}


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Batched UPDATE and DELETE statements bound to a transaction are undone by RollbackTransaction,
    leaving every seeded row as it was, and the same batches finalised by CommitTransaction persist.
    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_RollbackTransaction.html"""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    cluster_arn, secret_arn = _database(ctx, rds, sm, data)
    common = {"resourceArn": cluster_arn, "secretArn": secret_arn, "database": _DB}

    def table(**kw):
        out = data.execute_statement(sql=f"SELECT id, qty FROM {_TABLE} ORDER BY id", **common, **kw)
        return {row[0]["longValue"]: row[1]["longValue"] for row in out["records"]}

    def edit(txn):
        bumped = data.batch_execute_statement(
            sql=f"UPDATE {_TABLE} SET qty = qty + :delta WHERE id = :id", transactionId=txn,
            parameterSets=[[{"name": "id", "value": {"longValue": i}},
                            {"name": "delta", "value": {"longValue": d}}] for i, d in ((1, 5), (3, -7))],
            **common)
        dropped = data.batch_execute_statement(
            sql=f"DELETE FROM {_TABLE} WHERE id = :id", transactionId=txn,
            parameterSets=[[{"name": "id", "value": {"longValue": 4}}]], **common)
        assert len(bumped["updateResults"]) == 2 and len(dropped["updateResults"]) == 1, (
            f"each batch must report one update result per parameter set; got "
            f"{bumped['updateResults']!r} and {dropped['updateResults']!r}")

    data.execute_statement(sql=f"CREATE TABLE {_TABLE} (id int PRIMARY KEY, qty int NOT NULL)", **common)
    data.batch_execute_statement(
        sql=f"INSERT INTO {_TABLE} (id, qty) VALUES (:id, :qty)",
        parameterSets=[[{"name": "id", "value": {"longValue": i}},
                        {"name": "qty", "value": {"longValue": q}}] for i, q in _SEED.items()],
        **common)
    seeded = table()
    assert seeded == _SEED, f"the autocommitted seed batch must store {_SEED!r}; read {seeded!r}"
    edited = {1: 15, 2: 20, 3: 23}

    first = data.begin_transaction(**common)["transactionId"]
    assert isinstance(first, str) and 0 < len(first) <= 192, f"BeginTransaction returned transactionId {first!r}"
    edit(first)
    inside = table(transactionId=first)
    assert inside == edited, f"inside the transaction the batches must read as {edited!r}; read {inside!r}"
    outside = table()
    assert outside == _SEED, f"outside the open transaction the seed must be unchanged; read {outside!r}"
    rolled = data.rollback_transaction(resourceArn=cluster_arn, secretArn=secret_arn, transactionId=first)
    assert rolled["transactionStatus"] == "Rollback complete", (
        f"RollbackTransaction must report 'Rollback complete'; got {rolled['transactionStatus']!r}")
    restored = table()
    assert restored == _SEED, (
        f"the rollback must restore the updated values and the deleted row; expected {_SEED!r}, got {restored!r}")

    second = data.begin_transaction(**common)["transactionId"]
    assert isinstance(second, str) and 0 < len(second) <= 192, f"BeginTransaction returned transactionId {second!r}"
    assert second != first, "BeginTransaction must hand out a new transactionId after a rollback"
    edit(second)
    committed = data.commit_transaction(resourceArn=cluster_arn, secretArn=secret_arn, transactionId=second)
    assert committed["transactionStatus"] == "Transaction Committed", (
        f"CommitTransaction must report 'Transaction Committed'; got {committed['transactionStatus']!r}")
    final = table()
    assert final == edited, f"the committed batches must persist as {edited!r}; read {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
