"""rollback-transaction-on-a-stopped-cluster-rejected-and-the-open-write-never-lands."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rollback-transaction-on-a-stopped-cluster-rejected-and-the-open-write-never-lands"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB = "orders"
_OWNER = "ordersowner"
_TABLE = "pending_orders"
_MARK = [{"Key": "sim2real", "Value": "rds-data-rollback-stopped"}]

# Upper bounds for each provisioning wait; the check's remaining budget bounds them further.
_CLUSTER_UP_WAIT_S = 900
_WRITER_UP_WAIT_S = 1200
_STOP_WAIT_S = 900
_START_WAIT_S = 1200
_REMOVE_WAIT_S = 900

_ROLLED_BACK = "Rollback complete"

# Codes a writer answers while it is still coming up after a create or a start.
_NOT_READY = frozenset({"DatabaseResumingException", "DatabaseUnavailableException",
                        "InvalidResourceStateException", "BadRequestException"})


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(30.0, min(cap_s, left - 60.0))


def _poll(read, ready, limit_s: float, what: str):
    """Read, then back off from 2 s up to 30 s until ready(value); raises at the deadline."""
    stop_at = time.monotonic() + limit_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster_state(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _instance_state(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _retry_busy(call, busy_code: str, gone_code: str) -> None:
    """call(), retried at most 10 times with backoff while AWS answers busy_code."""
    pause = 2.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _remove_subnet_group(rds, name):
    _retry_busy(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                "InvalidDBSubnetGroupStateFault", "DBSubnetGroupNotFoundFault")


def _remove_cluster(rds, ident):
    _retry_busy(lambda: rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
                "InvalidDBClusterStateFault", "DBClusterNotFoundFault")
    _poll(lambda: _cluster_state(rds, ident), lambda c: c is None,
          _REMOVE_WAIT_S, f"cluster {ident} deleted")


def _remove_writer(rds, ident):
    _retry_busy(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident,
                                               SkipFinalSnapshot=True),
                "InvalidDBInstanceState", "DBInstanceNotFound")
    _poll(lambda: _instance_state(rds, ident), lambda i: i is None,
          _REMOVE_WAIT_S, f"writer {ident} deleted")


def _start_if_stopped(rds, ident):
    """Return a stopped cluster to available so its writer and itself can be deleted."""
    seen = _poll(lambda: _cluster_state(rds, ident),
                 lambda c: c is None or c["Status"] in ("available", "stopped"),
                 _STOP_WAIT_S, f"cluster {ident} settled")
    if seen is None or seen["Status"] == "available":
        return
    rds.start_db_cluster(DBClusterIdentifier=ident)
    _poll(lambda: _cluster_state(rds, ident),
          lambda c: c is not None and c["Status"] == "available",
          _START_WAIT_S, f"cluster {ident} started for deletion")


def _provision(ctx, rds):
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on and one writer.

    Returns (cluster identifier, cluster ARN, managed secret ARN, writer DbiResourceId).
    """
    group = ctx.unique_name("sim2real-rdsd-sng-")
    rds.create_db_subnet_group(DBSubnetGroupName=group,
                               DBSubnetGroupDescription="sim2real Data API subnets",
                               SubnetIds=ctx.network().subnet_ids, Tags=_MARK)
    ctx.on_cleanup(lambda g=group: _remove_subnet_group(rds, g))

    ident = ctx.unique_name("sim2real-rdsd-")
    rds.create_db_cluster(DBClusterIdentifier=ident, Engine="aurora-postgresql",
                          MasterUsername=_OWNER, ManageMasterUserPassword=True,
                          DatabaseName=_DB, EnableHttpEndpoint=True,
                          ServerlessV2ScalingConfiguration={"MinCapacity": 0.5,
                                                            "MaxCapacity": 1.0},
                          BackupRetentionPeriod=1, DeletionProtection=False,
                          DBSubnetGroupName=group, Tags=_MARK)
    ctx.on_cleanup(lambda i=ident: _remove_cluster(rds, i))

    writer = f"{ident}-w1"
    rds.create_db_instance(DBInstanceIdentifier=writer, DBClusterIdentifier=ident,
                           Engine="aurora-postgresql", DBInstanceClass="db.serverless",
                           PubliclyAccessible=False, Tags=_MARK)
    ctx.on_cleanup(lambda w=writer: _remove_writer(rds, w))

    cluster = _poll(lambda: _cluster_state(rds, ident),
                    lambda c: c is not None and c["Status"] == "available"
                    and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
                    _limit(ctx, _CLUSTER_UP_WAIT_S), f"cluster {ident} available")
    member = _poll(lambda: _instance_state(rds, writer),
                   lambda i: i is not None and i["DBInstanceStatus"] == "available",
                   _limit(ctx, _WRITER_UP_WAIT_S), f"writer {writer} available")

    arn = cluster["DBClusterArn"]
    assert arn == f"arn:aws:rds:{ctx.region}:{ctx.account}:cluster:{ident}", (
        f"DBClusterArn must name this cluster in this account and Region; got {arn!r}")
    secret = cluster["MasterUserSecret"]["SecretArn"]
    assert re.fullmatch(
        rf"arn:aws:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:[A-Za-z0-9/_+=.@!-]+",
        secret), f"the managed secret must be a Secrets Manager ARN here; got {secret!r}"
    dbi = member["DbiResourceId"]
    assert re.fullmatch(r"db-[A-Z0-9]{26}", dbi), (
        f"DbiResourceId must be db- and 26 upper-case alphanumerics; got {dbi!r}")
    return ident, arn, secret, dbi


def _until_serving(data, arn, secret):
    """SELECT 1 until the writer answers it, at most 10 tries, waiting out not-ready codes."""
    pause = 2.0
    for attempt in range(10):
        try:
            out = data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB,
                                         sql="SELECT 1")
            assert out["records"] == [[{"longValue": 1}]], f"SELECT 1 answered {out!r}"
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_READY or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 45.0)


def _refusal(call):
    """(code, HTTP status, message) of the ClientError call() raises; a success raises."""
    try:
        out = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Message"])
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {out!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RollbackTransaction on a stopped Aurora cluster is refused with InvalidResourceStateException
    naming the stopped writer; the write the open transaction held never lands, and once the
    cluster is started a new transaction rolls back normally."""
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    ident, arn, secret, dbi = _provision(ctx, rds)
    _until_serving(data, arn, secret)

    def sql(text, **extra):
        return data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB,
                                      sql=text, **extra)

    def ids(**extra):
        return [r[0]["longValue"]
                for r in sql(f"SELECT id FROM {_TABLE} ORDER BY id", **extra)["records"]]

    def open_txn():
        txn = data.begin_transaction(resourceArn=arn, secretArn=secret,
                                     database=_DB)["transactionId"]
        assert isinstance(txn, str) and 0 < len(txn) <= 192, (
            f"BeginTransaction must return a transactionId of 1 to 192 characters; got {txn!r}")
        return txn

    sql(f"CREATE TABLE {_TABLE} (id int PRIMARY KEY, note text NOT NULL)")

    # Control: on the running cluster a rollback discards the transaction's insert.
    first = open_txn()
    sql(f"INSERT INTO {_TABLE} (id, note) VALUES (1, 'discarded')", transactionId=first)
    done = data.rollback_transaction(resourceArn=arn, secretArn=secret, transactionId=first)
    assert done["transactionStatus"] == _ROLLED_BACK, (
        f"a rollback on the running cluster must answer {_ROLLED_BACK!r}; got {done!r}")
    assert ids() == [], f"the rolled-back insert must not be visible; got {ids()!r}"

    sql(f"INSERT INTO {_TABLE} (id, note) VALUES (2, 'committed')")
    held = open_txn()
    sql(f"INSERT INTO {_TABLE} (id, note) VALUES (3, 'held')", transactionId=held)
    assert ids(transactionId=held) == [2, 3], (
        f"the open transaction must read the committed row and its own insert; got "
        f"{ids(transactionId=held)!r}")
    assert ids() == [2], f"outside the transaction only the committed row is visible; got {ids()!r}"

    ctx.on_cleanup(lambda: _start_if_stopped(rds, ident))
    rds.stop_db_cluster(DBClusterIdentifier=ident)
    _poll(lambda: _cluster_state(rds, ident),
          lambda c: c is not None and c["Status"] == "stopped",
          _limit(ctx, _STOP_WAIT_S), f"cluster {ident} stopped")

    got = _refusal(lambda: data.rollback_transaction(resourceArn=arn, secretArn=secret,
                                                     transactionId=held))
    expected = ("InvalidResourceStateException", 400,
                f"The instance {dbi} is in stopped state. Please start the instance and try "
                f"again once the instance is available.")
    assert got == expected, (
        f"RollbackTransaction on a stopped cluster must answer {expected!r}; got {got!r}")

    rds.start_db_cluster(DBClusterIdentifier=ident)
    _poll(lambda: _cluster_state(rds, ident),
          lambda c: c is not None and c["Status"] == "available",
          _limit(ctx, _START_WAIT_S), f"cluster {ident} started")
    _until_serving(data, arn, secret)
    assert ids() == [2], (
        f"the insert the stopped cluster's open transaction held must never land; got {ids()!r}")

    again = open_txn()
    sql(f"INSERT INTO {_TABLE} (id, note) VALUES (4, 'discarded')", transactionId=again)
    assert ids(transactionId=again) == [2, 4], (
        f"the new transaction must read its own insert; got {ids(transactionId=again)!r}")
    done = data.rollback_transaction(resourceArn=arn, secretArn=secret, transactionId=again)
    assert done["transactionStatus"] == _ROLLED_BACK, (
        f"once the cluster runs again a rollback must answer {_ROLLED_BACK!r}; got {done!r}")
    assert ids() == [2], f"the second rolled-back insert must not be visible; got {ids()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
