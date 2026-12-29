"""execute-statement-uuid-array-column-returns-string-values-and-malformed-element-rejected."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-uuid-array-column-returns-string-values-and-malformed-element-rejected"
GROUP = "result-types"
SERVICES = ["rds-data"]

_DB = "uuidarr"
_LOGIN = "uuidowner"
_TAGS = [{"Key": "sim2real", "Value": "rds-data-uuid-array"}]

# Two fixed identifiers, so the stored array and its text form are known in advance.
_FIRST = str(uuid.UUID("0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"))
_SECOND = str(uuid.UUID("9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"))

_BAD = "not-a-uuid"
_REFUSED_CODE = "DatabaseErrorException"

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


def _refusal(call):
    """(code, message, status) of the ClientError call() raises; success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return (err.response["Error"]["Code"], err.response["Error"].get("Message"),
                err.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the statement was answered instead of refused: {answer.get('records')!r}")


def _exercise(data, cluster_arn, secret_arn):
    def run_sql(text):
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                      database=_DB, sql=text)

    # A single uuid and a text array are both result types the Data API returns.
    allowed = run_sql(f"SELECT CAST('{_FIRST}' AS uuid) AS one_id, "
                      f"ARRAY['{_FIRST}', '{_SECOND}']::text[] AS id_texts")
    want_row = [{"stringValue": _FIRST},
                {"arrayValue": {"stringValues": [_FIRST, _SECOND]}}]
    assert allowed.get("records") == [want_row], (
        f"a uuid column and a text[] column must come back as {[want_row]!r}; "
        f"got {allowed.get('records')!r}"
    )

    run_sql("CREATE TABLE tagged (k int PRIMARY KEY, ids uuid[] NOT NULL)")
    wrote = run_sql(f"INSERT INTO tagged (k, ids) VALUES (1, '{{{_FIRST},{_SECOND}}}'::uuid[])")
    assert wrote.get("numberOfRecordsUpdated") == 1, (
        f"inserting one uuid[] row must report 1 record updated; got "
        f"{wrote.get('numberOfRecordsUpdated')!r}"
    )
    # A stored uuid[] column is returned as an array of its ids in canonical text form.
    read = run_sql("SELECT ids FROM tagged WHERE k = 1").get("records")
    want_read = [[{"arrayValue": {"stringValues": [_FIRST, _SECOND]}}]]
    assert read == want_read, f"the uuid[] column must read {want_read!r}; got {read!r}"

    # One malformed element refuses the whole row; the engine names it and the literal's place.
    bad_sql = f"INSERT INTO tagged (k, ids) VALUES (2, '{{{_FIRST},{_BAD}}}'::uuid[])"
    position = bad_sql.index("'{") + 1
    want_msg = (f'ERROR: invalid input syntax for type uuid: "{_BAD}"; '
                f"Position: {position}; SQLState: 22P02")
    got = _refusal(lambda: run_sql(bad_sql))
    assert got == (_REFUSED_CODE, want_msg, 400), (
        f"a uuid[] literal with a malformed element must be refused with "
        f"{(_REFUSED_CODE, want_msg, 400)!r}; got {got!r}"
    )
    rows = run_sql("SELECT k FROM tagged ORDER BY k").get("records")
    assert rows == [[{"longValue": 1}]], f"the refused row must not be stored; keys read {rows!r}"

    # The same row with every element well formed is accepted.
    fixed = run_sql(f"INSERT INTO tagged (k, ids) VALUES (2, '{{{_SECOND},{_FIRST}}}'::uuid[])")
    assert fixed.get("numberOfRecordsUpdated") == 1, (
        f"the corrected uuid[] row must report 1 record updated; got "
        f"{fixed.get('numberOfRecordsUpdated')!r}"
    )
    after = run_sql("SELECT k, ids, cardinality(ids) FROM tagged ORDER BY k").get("records")
    want_after = [
        [{"longValue": 1}, {"arrayValue": {"stringValues": [_FIRST, _SECOND]}}, {"longValue": 2}],
        [{"longValue": 2}, {"arrayValue": {"stringValues": [_SECOND, _FIRST]}}, {"longValue": 2}],
    ]
    assert after == want_after, f"both uuid[] rows must read {want_after!r}; got {after!r}"


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteStatement returns a uuid[] column as an arrayValue of stringValues in element order,
    and refuses a uuid[] literal with one malformed element with DatabaseErrorException, storing
    nothing, while the same row with valid elements is accepted.
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    net = ctx.network()

    group = ctx.unique_name("sim2real-uuidarr-sng-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, SubnetIds=net.subnet_ids,
                               DBSubnetGroupDescription="sim2real uuid array results",
                               Tags=_TAGS)
    ctx.on_cleanup(lambda g=group: _remove_subnet_group(rds, g))

    offered = rds.describe_db_engine_versions(Engine="aurora-postgresql",
                                              DefaultOnly=True).get("DBEngineVersions") or []
    assert offered, f"aurora-postgresql has no default engine version in {ctx.region!r}"

    cluster_id = ctx.unique_name("sim2real-uuidarr-cl-")
    writer_id = ctx.unique_name("sim2real-uuidarr-wr-")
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
