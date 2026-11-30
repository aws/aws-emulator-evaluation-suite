"""transaction-calls-with-unusable-secrets-rejected-and-the-open-transaction-survives."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transaction-calls-with-unusable-secrets-rejected-and-the-open-transaction-survives"
GROUP = "transactions"
SERVICES = ["rds-data"]

_DB = "ledger"
_LOGIN = "ledgerowner"
_TABLE = "entries"
_MARK = [{"Key": "sim2real", "Value": "rds-data-unusable-secret"}]

# Writer provisioning measures about eight minutes; deletion of the writer and the cluster
# about as long again. These caps bound each wait; ctx.time_left() bounds them further.
_WRITER_READY_S = 1500
_WRITER_GONE_S = 1500
_CLUSTER_GONE_S = 900

_NOT_JSON = "The secret retrieved isn't valid JSON."
_NO_PASSWORD = "The secret retrieved is missing the username or password."


def _cap(ctx, ceiling):
    """ceiling seconds, or less when the runner has less time left."""
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(1.0, min(ceiling, remaining - 5.0))


def _wait_for(read, done, limit_s):
    """Read until done(value) or limit_s passes; returns the last value read."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    while True:
        value = read()
        if done(value) or time.monotonic() >= stop:
            return value
        # poll-interval: provisioning and deletion take minutes, so reads back off to 20 s.
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster_or_none(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as err:
        if err.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _writer_or_none(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as err:
        if err.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _remove_writer(rds, ident):
    """Delete the writer instance and wait until DescribeDBInstances no longer finds it."""
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    left = _wait_for(lambda: _writer_or_none(rds, ident), lambda w: w is None, _WRITER_GONE_S)
    assert left is None, f"writer still listed after delete: {left.get('DBInstanceStatus')!r}"


def _remove_cluster(rds, ident):
    """Delete the cluster without a final snapshot and wait until it is gone."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    left = _wait_for(lambda: _cluster_or_none(rds, ident), lambda c: c is None, _CLUSTER_GONE_S)
    assert left is None, f"cluster still listed after delete: {left.get('Status')!r}"


def _remove_subnet_group(rds, name):
    """Delete the subnet group, backing off while a deleting cluster still holds it."""
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"subnet group {name} was still in use after 10 delete attempts")


def _remove_secret(sm, arn):
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call):
    """(code, HTTP status, message) of the ClientError call() raises; a success raises."""
    try:
        answer = call()
    except ClientError as err:
        return (err.response["Error"]["Code"], err.response["ResponseMetadata"]["HTTPStatusCode"],
                err.response["Error"].get("Message"))
    body = {k: v for k, v in answer.items() if k != "ResponseMetadata"}
    raise AssertionError(f"the call was expected to be refused but succeeded with {body!r}")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Transaction calls refuse a secret that is not JSON or lacks a password, an absent secret or
    cluster and a wrong password, each with its own code; none ends the open transaction, which
    another secret with the same credentials commits. A secret repaired in place is accepted.
    """
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    password = sm.get_random_password(PasswordLength=28, ExcludePunctuation=True)["RandomPassword"]

    def new_secret(role, text):
        arn = sm.create_secret(Name=ctx.unique_name(f"sim2real-rdsdata-{role}-"),
                               SecretString=text, Tags=_MARK)["ARN"]
        ctx.on_cleanup(lambda a=arn: _remove_secret(sm, a))
        return arn

    owner = new_secret("owner", json.dumps({"username": _LOGIN, "password": password}))
    owner_copy = new_secret("copy", json.dumps({"username": _LOGIN, "password": password}))
    not_json = new_secret("text", f"{_LOGIN}:{password}")
    no_password = new_secret("nopw", json.dumps({"username": _LOGIN}))
    stale = new_secret("stale", json.dumps({"username": _LOGIN, "password": password[::-1]}))

    group = ctx.unique_name("sim2real-rdsdata-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real ledger",
                               SubnetIds=ctx.network().subnet_ids, Tags=_MARK)
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, group))
    cluster_id = ctx.unique_name("sim2real-rdsdata-ledger-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql", DatabaseName=_DB,
        MasterUsername=_LOGIN, MasterUserPassword=password, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=group, DeletionProtection=False, Tags=_MARK,
    )
    ctx.on_cleanup(lambda: _remove_cluster(rds, cluster_id))
    writer_id = ctx.unique_name("sim2real-rdsdata-writer-")
    rds.create_db_instance(DBInstanceIdentifier=writer_id, DBClusterIdentifier=cluster_id,
                           Engine="aurora-postgresql", DBInstanceClass="db.serverless",
                           PubliclyAccessible=False, Tags=_MARK)
    ctx.on_cleanup(lambda: _remove_writer(rds, writer_id))
    writer = _wait_for(lambda: _writer_or_none(rds, writer_id),
                       lambda w: w is not None and w["DBInstanceStatus"] == "available",
                       _cap(ctx, _WRITER_READY_S))
    assert writer is not None and writer["DBInstanceStatus"] == "available", (
        f"the writer must become available; last status {(writer or {}).get('DBInstanceStatus')!r}"
    )
    cluster_arn = _cluster_or_none(rds, cluster_id)["DBClusterArn"]

    def run_sql(sql, secret=owner, **extra):
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret, database=_DB,
                                      sql=sql, **extra)

    def ids_seen(**extra):
        rows = run_sql(f"SELECT id FROM {_TABLE} ORDER BY id", **extra)["records"]
        return [row[0]["longValue"] for row in rows]

    run_sql(f"CREATE TABLE {_TABLE} (id bigint PRIMARY KEY)")

    # BeginTransaction reads the secret before it opens anything.
    for secret, message, what in ((not_json, _NOT_JSON, "a secret that is not JSON"),
                                  (no_password, _NO_PASSWORD, "a secret with no password")):
        got = _refused(lambda s=secret: data.begin_transaction(
            resourceArn=cluster_arn, secretArn=s, database=_DB))
        assert got == ("InvalidSecretException", 400, message), (
            f"BeginTransaction with {what} must answer InvalidSecretException 400 {message!r}; "
            f"got {got!r}"
        )
    got = _refused(lambda: data.batch_execute_statement(
        resourceArn=cluster_arn, secretArn=no_password, database=_DB,
        sql=f"INSERT INTO {_TABLE} (id) VALUES (:id)",
        parameterSets=[[{"name": "id", "value": {"longValue": 99}}]]))
    assert got == ("InvalidSecretException", 400, _NO_PASSWORD), (
        f"BatchExecuteStatement with a secret with no password must answer "
        f"InvalidSecretException 400 {_NO_PASSWORD!r}; got {got!r}"
    )

    txn = data.begin_transaction(resourceArn=cluster_arn, secretArn=owner,
                                 database=_DB)["transactionId"]
    run_sql(f"INSERT INTO {_TABLE} (id) VALUES (7)", transactionId=txn)
    inside = ids_seen(transactionId=txn)
    assert inside == [7], f"the open transaction must read its own insert [7]; got {inside!r}"

    absent_secret = owner.rsplit(":", 1)[0] + ":" + ctx.unique_name("sim2real-rdsdata-none-")
    absent_cluster = cluster_arn.rsplit(":", 1)[0] + ":" + ctx.unique_name("sim2real-rdsdata-none-")
    refusals = (
        (cluster_arn, no_password, txn,
         ("InvalidSecretException", 400, _NO_PASSWORD), "a secret with no password"),
        (cluster_arn, absent_secret, txn,
         ("SecretsErrorException", 400, f"The secret {absent_secret} wasn't found."),
         "a secret ARN that does not exist"),
        (absent_cluster, owner, txn,
         ("HttpEndpointNotEnabledException", 400,
          f"HttpEndpoint is not enabled for resource {absent_cluster}."),
         "a cluster ARN that does not exist"),
        (cluster_arn, stale, txn,
         ("TransactionNotFoundException", 404, f"The transaction id {txn} wasn't found"),
         "a secret holding the wrong password"),
    )
    for resource, secret, tid, expected, what in refusals:
        got = _refused(lambda r=resource, s=secret, t=tid: data.commit_transaction(
            resourceArn=r, secretArn=s, transactionId=t))
        assert got == expected, f"CommitTransaction with {what} must answer {expected!r}; got {got!r}"

    outside = ids_seen()
    assert outside == [], (
        f"refused commits must not publish the transaction's insert or the refused batch; "
        f"another session read {outside!r}"
    )
    committed = data.commit_transaction(resourceArn=cluster_arn, secretArn=owner_copy,
                                        transactionId=txn)
    assert committed.get("transactionStatus") == "Transaction Committed", (
        f"the transaction must still be open after the refused commits, and a second secret with "
        f"the same credentials commits it; got {committed.get('transactionStatus')!r}"
    )
    outside = ids_seen()
    assert outside == [7], f"the committed insert must be readable outside it as [7]; got {outside!r}"

    # Repairing the refused secret in place makes the same ARN usable for BeginTransaction.
    sm.put_secret_value(SecretId=no_password,
                        SecretString=json.dumps({"username": _LOGIN, "password": password}))
    opened = None
    pause = 2.0
    for _ in range(10):
        try:
            opened = data.begin_transaction(resourceArn=cluster_arn, secretArn=no_password,
                                            database=_DB)["transactionId"]
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidSecretException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    assert opened, "BeginTransaction must accept the secret once it holds the username and password"
    ended = data.rollback_transaction(resourceArn=cluster_arn, secretArn=no_password,
                                      transactionId=opened)
    assert ended.get("transactionStatus") == "Rollback complete", (
        f"the transaction opened with the repaired secret must roll back; got {ended!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
