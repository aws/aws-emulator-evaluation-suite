"""rollback-transaction-secret-without-password-rejected-and-transaction-kept."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rollback-transaction-secret-without-password-rejected-and-transaction-kept"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB_NAME = "ledger"
_ADMIN = "ledgeradmin"
_TAGS = [{"Key": "sim2real", "Value": "rollback-transaction-secret-without-password-rejected-and-transaction-kept"}]
_NO_PASSWORD = '{"username": "ledgeradmin"}'

# A Serverless v2 writer takes about ten minutes to become available; these ceilings are the
# check's declared waits.
_WRITER_WAIT_S = 1200
_CLUSTER_WAIT_S = 600
_WARMUP_WAIT_S = 300
_DELETE_WAIT_S = 900


def _budget_s(ctx, want_s: float) -> float:
    """The smaller of a wait's own ceiling and what is left of the check's budget."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 120.0))


def _wait_for(read, done, *, limit_s: float, what: str):
    """Read until done(value) holds; raise naming the last value after limit_s seconds."""
    deadline = time.monotonic() + limit_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen; last observed {value!r}")
        time.sleep(2)
        value = read()
    return value


def _rejection(fn) -> ClientError:
    """The ClientError fn() raises; a call that succeeds raises AssertionError with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded with {answer!r}")


def _describe_cluster(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _describe_member(rds, member_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=member_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_member(rds, member_id):
    """Delete the writer and wait until it is gone, so the cluster delete that follows is accepted."""
    try:
        rds.delete_db_instance(DBInstanceIdentifier=member_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait_for(lambda: _describe_member(rds, member_id), lambda m: m is None,
              limit_s=_DELETE_WAIT_S, what=f"deletion of writer {member_id}")


def _drop_cluster(rds, cluster_id):
    """Delete the cluster (retrying while it still reports a member) and wait until it is gone."""
    for attempt in range(10):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    _wait_for(lambda: _describe_cluster(rds, cluster_id), lambda c: c is None,
              limit_s=_DELETE_WAIT_S, what=f"deletion of cluster {cluster_id}")


def _drop_subnet_group(rds, name):
    """Delete the subnet group, backing off while a deleting cluster still holds it."""
    for attempt in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _drop_secret(sm, secret_arn):
    try:
        sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _assert_secret_arn(ctx, arn, name_pattern):
    """A Secrets Manager secret ARN in this account and Region: the name plus a six-character suffix."""
    shape = (rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
             rf":secret:{name_pattern}-[A-Za-z0-9]{{6}}")
    assert re.fullmatch(shape, arn or ""), f"secret ARN does not match {shape!r}: got {arn!r}"


def _data_api_cluster(ctx):
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on and an RDS-managed secret.

    Returns (cluster_arn, managed_secret_arn); every piece is deleted by this check.
    """
    rds = ctx.client("rds")
    engines = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True)["DBEngineVersions"]
    assert engines, f"no default aurora-postgresql engine version is offered in {ctx.region!r}"

    subnet_group = ctx.unique_name("sim2real-till-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real till cluster subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, subnet_group))

    cluster_id = ctx.unique_name("sim2real-till-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        EngineVersion=engines[0]["EngineVersion"],
        DatabaseName=_DB_NAME,
        MasterUsername=_ADMIN,
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id))

    member_id = ctx.unique_name("sim2real-till-w-")
    rds.create_db_instance(
        DBInstanceIdentifier=member_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_member(rds, member_id))

    _wait_for(lambda: (_describe_member(rds, member_id) or {}).get("DBInstanceStatus"),
              lambda s: s == "available", limit_s=_budget_s(ctx, _WRITER_WAIT_S),
              what=f"writer {member_id} becoming available")
    cluster = _wait_for(
        lambda: _describe_cluster(rds, cluster_id),
        lambda c: c is not None and c.get("Status") == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        limit_s=_budget_s(ctx, _CLUSTER_WAIT_S), what=f"cluster {cluster_id} available with an active secret")
    assert cluster.get("HttpEndpointEnabled") is True, (
        f"EnableHttpEndpoint=True was sent but the cluster reports "
        f"HttpEndpointEnabled={cluster.get('HttpEndpointEnabled')!r}"
    )
    cluster_arn = cluster.get("DBClusterArn")
    cluster_shape = (rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                     rf":cluster:{re.escape(cluster_id)}")
    assert re.fullmatch(cluster_shape, cluster_arn or ""), (
        f"DBClusterArn does not match {cluster_shape!r}: got {cluster_arn!r}"
    )
    managed_secret = cluster["MasterUserSecret"].get("SecretArn")
    _assert_secret_arn(ctx, managed_secret, r"rds![^:]+")
    return cluster_arn, managed_secret


def _first_statement(ctx, data, cluster_arn, secret_arn):
    """Retry a trivial statement while the freshly enabled Data API endpoint warms up."""
    deadline = time.monotonic() + _budget_s(ctx, _WARMUP_WAIT_S)
    while True:
        try:
            return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                          database=_DB_NAME, sql="SELECT 1")
        except ClientError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(f"the Data API never accepted SELECT 1: {exc!r}") from exc
            time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RollbackTransaction with a secret lacking a password is refused with InvalidSecretException
    and leaves the transaction open for a later commit; with the valid secret a rollback discards its row.
    """
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    cluster_arn, good_secret = _data_api_cluster(ctx)
    _first_statement(ctx, data, cluster_arn, good_secret)

    table = "tills"
    data.execute_statement(resourceArn=cluster_arn, secretArn=good_secret, database=_DB_NAME,
                           sql=f"CREATE TABLE {table} (label text PRIMARY KEY)")

    bad_name = ctx.unique_name("sim2real-till-nopass-")
    bad_secret = sm.create_secret(
        Name=bad_name,
        SecretString=_NO_PASSWORD,
        Tags=_TAGS,
    )["ARN"]
    ctx.on_cleanup(lambda arn=bad_secret: _drop_secret(sm, arn))
    _assert_secret_arn(ctx, bad_secret, re.escape(bad_name))

    def labels():
        out = data.execute_statement(resourceArn=cluster_arn, secretArn=good_secret,
                                     database=_DB_NAME, sql=f"SELECT label FROM {table}")
        return sorted(r[0]["stringValue"] for r in out["records"])

    txn = data.begin_transaction(resourceArn=cluster_arn, secretArn=good_secret,
                                 database=_DB_NAME)["transactionId"]
    data.execute_statement(resourceArn=cluster_arn, secretArn=good_secret, database=_DB_NAME,
                           transactionId=txn, sql=f"INSERT INTO {table} VALUES ('drawer-a')")
    assert labels() == [], f"an uncommitted row is visible outside its transaction: {labels()!r}"

    err = _rejection(lambda: data.rollback_transaction(
        resourceArn=cluster_arn, secretArn=bad_secret, transactionId=txn))
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert got == ("InvalidSecretException",
                   "The secret retrieved is missing the username or password."), (
        f"a rollback authenticated by a secret with no password answered {got!r}"
    )
    status = err.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"InvalidSecretException is modelled as HTTP 400, got {status!r}"

    done = data.commit_transaction(resourceArn=cluster_arn, secretArn=good_secret,
                                   transactionId=txn)
    assert done["transactionStatus"] == "Transaction Committed", (
        f"the transaction the refused rollback left open should commit, got {done!r}"
    )
    assert labels() == ["drawer-a"], (
        f"the committed transaction should hold ['drawer-a'], the table holds {labels()!r}"
    )

    second = data.begin_transaction(resourceArn=cluster_arn, secretArn=good_secret,
                                    database=_DB_NAME)["transactionId"]
    data.execute_statement(resourceArn=cluster_arn, secretArn=good_secret, database=_DB_NAME,
                           transactionId=second, sql=f"INSERT INTO {table} VALUES ('drawer-b')")
    undone = data.rollback_transaction(resourceArn=cluster_arn, secretArn=good_secret,
                                       transactionId=second)
    assert undone["transactionStatus"] == "Rollback complete", (
        f"a rollback authenticated by the cluster's valid secret should complete, got {undone!r}"
    )
    assert labels() == ["drawer-a"], (
        f"the rolled-back row must not persist; the table holds {labels()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
