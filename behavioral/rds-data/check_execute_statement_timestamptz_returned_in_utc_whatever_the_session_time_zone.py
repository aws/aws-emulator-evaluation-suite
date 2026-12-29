"""execute-statement-timestamptz-returned-in-utc-whatever-the-session-time-zone."""

from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-timestamptz-returned-in-utc-whatever-the-session-time-zone"
GROUP = "result-types"
SERVICES = ["rds-data"]

_DB = "zonedb"
_LOGIN = "zoneowner"
_TAGS = [{"Key": "sim2real", "Value": "rds-data-timestamptz-utc"}]

# Asia/Kolkata is +05:30 all year; America/Los_Angeles is -08:00 on this date, before DST starts.
_EAST, _EAST_OFFSET = "Asia/Kolkata", datetime.timedelta(hours=5, minutes=30)
_WEST, _WEST_OFFSET = "America/Los_Angeles", datetime.timedelta(hours=-8)
_INSTANT = datetime.datetime(2026, 3, 4, 5, 6, 7, tzinfo=datetime.timezone.utc)
_LOCAL_WALL = datetime.datetime(2026, 3, 4, 23, 45, 0)

# A Serverless v2 writer takes minutes to come up and to go away; every wait is also held
# under what the runner has left.
_READY_BUDGET_S = 1200
_GONE_BUDGET_S = 900
_WARM_CODES = ("DatabaseResumingException", "DatabaseUnavailableException",
               "HttpEndpointNotEnabledException")


def _allowance(ctx, want_s):
    left = ctx.time_left()
    left = 3600.0 if left is None else left
    return max(5.0, min(want_s, left - 15.0))


def _until(probe, accept, budget_s, label):
    """Read probe() every 2 s until accept() holds; raise with the last reading when time is up."""
    stop = time.monotonic() + budget_s
    seen = probe()
    while not accept(seen):
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last saw {seen!r}")
        time.sleep(2)
        seen = probe()
    return seen


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as err:
        if err.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    return None


def _instance_status(rds, ident):
    try:
        rows = rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
        return None
    return rows[0]["DBInstanceStatus"]


def _remove_instance(rds, ident, budget_s):
    """Delete the writer instance and wait until it no longer describes."""
    if _instance_status(rds, ident) not in (None, "deleting"):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
        except ClientError as err:
            if err.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _until(lambda: _instance_status(rds, ident), lambda s: s is None, budget_s,
           "writer instance deleted")


def _remove_cluster(rds, ident, budget_s):
    """Delete the cluster, which RDS refuses while its writer is still leaving, then wait it out."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        found = _cluster(rds, ident)
        if found is None:
            return
        if found["Status"] == "deleting":
            break
        try:
            rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or attempt == 9 or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _until(lambda: _cluster(rds, ident), lambda c: c is None,
           max(5.0, stop - time.monotonic()), "cluster deleted")


def _remove_subnet_group(rds, name):
    """Delete the subnet group; a cluster still leaving holds it, so back off and retry."""
    pause = 2.0
    for attempt in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _pg_text(moment, offset):
    """How PostgreSQL prints a timestamptz in a zone at offset: hours alone when minutes are 0."""
    local = (moment + offset).replace(tzinfo=None)
    sign = "+" if offset >= datetime.timedelta(0) else "-"
    minutes = abs(int(offset.total_seconds())) // 60
    zone = f"{sign}{minutes // 60:02d}" + (f":{minutes % 60:02d}" if minutes % 60 else "")
    return f"{local:%Y-%m-%d %H:%M:%S}{zone}"


def _exercise(data, cluster_arn, secret_arn):
    def run_sql(text, txn=None):
        extra = {"transactionId": txn} if txn else {}
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                      database=_DB, sql=text, **extra)

    def begin():
        txn = data.begin_transaction(resourceArn=cluster_arn, secretArn=secret_arn,
                                     database=_DB)["transactionId"]
        assert isinstance(txn, str) and 0 < len(txn) <= 192, (
            f"BeginTransaction must return a transaction id of 1-192 characters; got {txn!r}"
        )
        return txn

    run_sql("CREATE TABLE stamps (k int PRIMARY KEY, at timestamptz NOT NULL)")
    instant_utc = f"{_INSTANT:%Y-%m-%d %H:%M:%S}"
    stored_utc = _LOCAL_WALL - _EAST_OFFSET

    # Inside one transaction the session zone persists: the engine renders text in it, while
    # the Data API value of the same timestamptz stays in UTC.
    east = begin()
    run_sql(f"SET TIME ZONE '{_EAST}'", east)
    seen = run_sql(f"SELECT current_setting('TimeZone'), TIMESTAMPTZ '{instant_utc}+00', "
                   f"(TIMESTAMPTZ '{instant_utc}+00')::text", east).get("records")
    want = [[{"stringValue": _EAST}, {"stringValue": instant_utc},
             {"stringValue": _pg_text(_INSTANT, _EAST_OFFSET)}]]
    assert seen == want, (
        f"under session zone {_EAST} the zone setting, the timestamptz value and its text form "
        f"must read {want!r}; got {seen!r}"
    )
    # A literal with no offset is taken in the session zone, so it is stored 5:30 earlier in UTC.
    wrote = run_sql(f"INSERT INTO stamps (k, at) VALUES (1, '{_LOCAL_WALL:%Y-%m-%d %H:%M:%S}') "
                    f"RETURNING at", east)
    assert wrote.get("records") == [[{"stringValue": f"{stored_utc:%Y-%m-%d %H:%M:%S}"}]], (
        f"the row written at {_LOCAL_WALL} {_EAST} must be returned as its UTC time "
        f"{stored_utc:%Y-%m-%d %H:%M:%S}; got {wrote.get('records')!r}"
    )
    done = data.commit_transaction(resourceArn=cluster_arn, secretArn=secret_arn,
                                   transactionId=east)
    assert done.get("transactionStatus") == "Transaction Committed", (
        f"CommitTransaction must report 'Transaction Committed'; got {done.get('transactionStatus')!r}"
    )

    # A different session zone in a later transaction changes only the engine's text form.
    epoch = int(stored_utc.replace(tzinfo=datetime.timezone.utc).timestamp())
    west = begin()
    run_sql(f"SET TIME ZONE '{_WEST}'", west)
    seen = run_sql("SELECT current_setting('TimeZone'), at, at::text, "
                   "extract(epoch FROM at)::bigint FROM stamps WHERE k = 1", west).get("records")
    stored_utc_aware = stored_utc.replace(tzinfo=datetime.timezone.utc)
    want = [[{"stringValue": _WEST}, {"stringValue": f"{stored_utc:%Y-%m-%d %H:%M:%S}"},
             {"stringValue": _pg_text(stored_utc_aware, _WEST_OFFSET)}, {"longValue": epoch}]]
    assert seen == want, (
        f"under session zone {_WEST} the stored row must read {want!r} (value in UTC, text in "
        f"the session zone, the same epoch); got {seen!r}"
    )
    undone = data.rollback_transaction(resourceArn=cluster_arn, secretArn=secret_arn,
                                       transactionId=west)
    assert undone.get("transactionStatus") == "Rollback complete", (
        f"RollbackTransaction must report 'Rollback complete'; got "
        f"{undone.get('transactionStatus')!r}"
    )

    # Outside any transaction the committed row reads the same UTC value and epoch.
    plain = run_sql("SELECT at, extract(epoch FROM at)::bigint FROM stamps WHERE k = 1")
    want = [[{"stringValue": f"{stored_utc:%Y-%m-%d %H:%M:%S}"}, {"longValue": epoch}]]
    assert plain.get("records") == want, (
        f"the committed row read with no transaction must be {want!r}; got {plain.get('records')!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteStatement returns a timestamptz in UTC whatever the session TimeZone a transaction
    set, while the engine's own text form follows that zone and a zoneless literal is read in it.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.limitations.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    net = ctx.network()

    group = ctx.unique_name("sim2real-tzutc-sng-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, SubnetIds=net.subnet_ids,
                               DBSubnetGroupDescription="sim2real timestamptz in utc",
                               Tags=_TAGS)
    ctx.on_cleanup(lambda g=group: _remove_subnet_group(rds, g))

    offered = rds.describe_db_engine_versions(Engine="aurora-postgresql",
                                              DefaultOnly=True).get("DBEngineVersions") or []
    assert offered, f"aurora-postgresql has no default engine version in {ctx.region!r}"

    cluster_id = ctx.unique_name("sim2real-tzutc-cl-")
    writer_id = ctx.unique_name("sim2real-tzutc-wr-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql",
        EngineVersion=offered[0]["EngineVersion"], DatabaseName=_DB,
        MasterUsername=_LOGIN, ManageMasterUserPassword=True, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=group, BackupRetentionPeriod=1, DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda c=cluster_id: _remove_cluster(rds, c, _GONE_BUDGET_S))
    rds.create_db_instance(
        DBInstanceIdentifier=writer_id, DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql", DBInstanceClass="db.serverless",
        PubliclyAccessible=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda w=writer_id: _remove_instance(rds, w, _GONE_BUDGET_S))

    # Deleting the writer and cluster takes longer than the cleanup window, so it starts here.
    try:
        _until(lambda: _instance_status(rds, writer_id), lambda s: s == "available",
               _allowance(ctx, _READY_BUDGET_S), "writer instance available")
        ready = _until(
            lambda: _cluster(rds, cluster_id),
            lambda c: c is not None and c["Status"] == "available"
            and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
            _allowance(ctx, _READY_BUDGET_S), "cluster available with its secret active")
        assert ready.get("HttpEndpointEnabled") is True, (
            f"the cluster must report the Data API enabled; HttpEndpointEnabled="
            f"{ready.get('HttpEndpointEnabled')!r}"
        )
        cluster_arn = ready["DBClusterArn"]
        secret_arn = ready["MasterUserSecret"]["SecretArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:"
            rf"{re.escape(cluster_id)}", cluster_arn or ""), (
            f"DescribeDBClusters must return the cluster's own ARN; got {cluster_arn!r}")
        assert re.fullmatch(
            rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+",
            secret_arn or ""), (
            f"the cluster's managed secret must be a Secrets Manager ARN; got {secret_arn!r}")

        # A newly available writer can still answer that it is resuming or unavailable.
        pause = 2.0
        for attempt in range(10):
            try:
                data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                       database=_DB, sql="SELECT 1")
                break
            except ClientError as err:
                if err.response["Error"]["Code"] not in _WARM_CODES or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

        _exercise(data, cluster_arn, secret_arn)
    finally:
        try:
            _remove_instance(rds, writer_id, _allowance(ctx, _GONE_BUDGET_S))
        finally:
            _remove_cluster(rds, cluster_id, _allowance(ctx, _GONE_BUDGET_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
