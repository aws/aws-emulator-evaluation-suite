"""begin-transaction-with-a-wrong-password-secret-rejected-while-a-correct-secret-opens-one."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "begin-transaction-with-a-wrong-password-secret-rejected-while-a-correct-secret-opens-one"
GROUP = "rejection"
SERVICES = ["rds-data"]

_DB = "stock"
_OWNER = "stockowner"
_TABLE = "shelf_items"
_MARK = [{"Key": "sim2real", "Value": "rds-data-begin-wrong-password"}]

# Upper bounds for each provisioning wait; the check's remaining budget bounds them further.
_CLUSTER_UP_WAIT_S = 900
_WRITER_UP_WAIT_S = 1200
_REMOVE_WAIT_S = 900

_COMMITTED = "Transaction Committed"
_AUTH_FAILED = ("DatabaseErrorException", 400,
                f'ERROR: password authentication failed for user "{_OWNER}"; SQLState: 28P01')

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


def _remove_secret(sm, arn):
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _own_secret(ctx, sm, password: str, purpose: str) -> str:
    """An owner login secret holding password; its ARN shape-checked, its delete registered."""
    arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rdsd-cred-"),
        Description=f"sim2real Data API login with {purpose}",
        SecretString=json.dumps({"username": _OWNER, "password": password}),
        Tags=_MARK)["ARN"]
    ctx.on_cleanup(lambda a=arn: _remove_secret(sm, a))
    assert re.fullmatch(
        rf"arn:aws:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        r"sim2real-rdsd-cred-[0-9a-f]{12}-[A-Za-z0-9]{6}", arn), (
        f"CreateSecret must return this secret's ARN with a six-character suffix; got {arn!r}")
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BeginTransaction with a secret whose password the database rejects is refused with the
    engine's authentication error and a transaction already open still commits its write, while a
    secret with the right password opens one whose commit another session reads."""
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    _ident, arn, managed, _dbi = _provision(ctx, rds)
    _until_serving(data, arn, managed)

    def sql(text, secret=managed, **extra):
        return data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB,
                                      sql=text, **extra)

    def ids():
        return [r[0]["longValue"]
                for r in sql(f"SELECT id FROM {_TABLE} ORDER BY id")["records"]]

    sql(f"CREATE TABLE {_TABLE} (id int PRIMARY KEY)")
    login = json.loads(sm.get_secret_value(SecretId=managed)["SecretString"])
    assert login.get("username") == _OWNER and login.get("password"), (
        f"the managed secret must hold the owner login and a password; got keys {sorted(login)!r}")

    wrong = _own_secret(ctx, sm, login["password"] + "x", "a password the database rejects")

    # Control: the managed secret holds a transaction open with an uncommitted write.
    held = data.begin_transaction(resourceArn=arn, secretArn=managed,
                                  database=_DB)["transactionId"]
    assert isinstance(held, str) and 0 < len(held) <= 192, (
        f"BeginTransaction must return a transactionId of 1 to 192 characters; got {held!r}")
    sql(f"INSERT INTO {_TABLE} (id) VALUES (1)", transactionId=held)

    got = _refusal(lambda: data.begin_transaction(resourceArn=arn, secretArn=wrong,
                                                  database=_DB))
    assert got == _AUTH_FAILED, (
        f"BeginTransaction with a wrong-password secret must answer {_AUTH_FAILED!r}; got {got!r}")
    assert ids() == [], (
        f"the held transaction's write must still be uncommitted after the refusal; got {ids()!r}")
    kept = data.commit_transaction(resourceArn=arn, secretArn=managed, transactionId=held)
    assert kept["transactionStatus"] == _COMMITTED, (
        f"the transaction held across the refusal must commit with {_COMMITTED!r}; got {kept!r}")
    assert ids() == [1], (
        f"the held transaction's write must land once it commits; got {ids()!r}")

    # A second secret holding the right password, on the same cluster, opens a transaction.
    right = _own_secret(ctx, sm, login["password"], "the password the database accepts")
    assert right != wrong, "the two secrets must have distinct ARNs"
    opened = data.begin_transaction(resourceArn=arn, secretArn=right,
                                    database=_DB)["transactionId"]
    assert isinstance(opened, str) and 0 < len(opened) <= 192, (
        f"the correct secret must open a transaction; got {opened!r}")
    sql(f"INSERT INTO {_TABLE} (id) VALUES (5)", secret=right, transactionId=opened)
    assert ids() == [1], f"the uncommitted insert must not be visible outside; got {ids()!r}"
    done = data.commit_transaction(resourceArn=arn, secretArn=right, transactionId=opened)
    assert done["transactionStatus"] == _COMMITTED, (
        f"the commit must answer {_COMMITTED!r}; got {done!r}")
    assert ids() == [1, 5], (
        f"the committed insert must be visible to another session; got {ids()!r}")

    again = _refusal(lambda: data.begin_transaction(resourceArn=arn, secretArn=wrong,
                                                    database=_DB))
    assert again == _AUTH_FAILED, (
        f"the wrong-password secret must still be refused after the correct one succeeded with "
        f"{_AUTH_FAILED!r}; got {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
