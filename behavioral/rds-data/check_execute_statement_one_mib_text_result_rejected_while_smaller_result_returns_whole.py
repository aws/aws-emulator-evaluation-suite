"""execute-statement-one-mib-text-result-rejected-while-smaller-result-returns-whole."""

from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-one-mib-text-result-rejected-while-smaller-result-returns-whole"
GROUP = "limits"
SERVICES = ["rds-data"]

_DBNAME = "limitdb"
_ADMIN = "limitadmin"
_TAG = [{"Key": "sim2real", "Value": "rds-data-result-size-limit"}]

_MIB = 1024 * 1024
# A result well inside the limit, one cell or spread over rows each under 64 KB.
_INSIDE = 1_000_000
_INSIDE_ROWS, _INSIDE_ROW_CHARS = 16, 62_500
# Rows each far under the limit whose total is over it, so only a result-set count refuses them.
_OVER_ROWS, _OVER_ROW_CHARS = 20, 60_000

_OVER_CODE = "UnsupportedResultException"
_OVER_MSG = "The result exceeds the size limit 1 MB."

# Provisioning a Serverless v2 writer takes several minutes; each wait is still capped by the
# runner's remaining time so it fails with its own message.
_PROVISION_WAIT_S = 1200
_DELETE_WAIT_S = 900


def _cap(ctx, wanted_s):
    """Seconds a wait may take: wanted_s, or less when the runner stops sooner."""
    left = ctx.time_left()
    return wanted_s if left is None else max(1.0, min(wanted_s, left - 10.0))


def _wait(read, done, timeout_s, what):
    """Poll read() every 2 s until done(value); raise naming the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _cluster_state(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _writer_status(rds, writer_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=writer_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise
    return found["DBInstanceStatus"]


def _drop_writer(rds, writer_id, timeout_s):
    """Delete the writer and wait until DescribeDBInstances no longer finds it."""
    try:
        rds.delete_db_instance(DBInstanceIdentifier=writer_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "DBInstanceNotFound":
            return
        if code != "InvalidDBInstanceState":
            raise
    _wait(lambda: _writer_status(rds, writer_id), lambda s: s is None, timeout_s,
          f"writer {writer_id} gone")


def _drop_cluster(rds, cluster_id, timeout_s):
    """Delete the cluster once its writer has left, then wait until it is gone."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    for _attempt in range(10):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() >= deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _wait(lambda: _cluster_state(rds, cluster_id), lambda c: c is None,
          max(1.0, deadline - time.monotonic()), f"cluster {cluster_id} gone")


def _drop_subnet_group(rds, name):
    """Delete the subnet group, waiting with backoff while a deleting cluster still holds it."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refused(call):
    """The ClientError call() raised; a call that succeeds is itself the failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc
    raise AssertionError(
        f"the statement was accepted, answering {len(answer.get('records') or [])} record(s)"
    )


def _cells(answer):
    """The stringValue of every cell in every record of an ExecuteStatement answer."""
    return [[cell.get("stringValue") for cell in row] for row in answer.get("records") or []]


def _sizes(cells):
    """Each cell's character count, or its repr when it is not a string, so a message stays short."""
    return [[len(c) if isinstance(c, str) else repr(c) for c in row] for row in cells]


def _grade(data, cluster_arn, secret_arn):
    def sql(text):
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                      database=_DBNAME, sql=text)

    def refusal_of(text):
        exc = _refused(lambda: sql(text))
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])

    want = (_OVER_CODE, _OVER_MSG, 400)
    sql("CREATE TABLE payload (id int PRIMARY KEY, body text NOT NULL)")
    stored = sql(f"INSERT INTO payload (id, body) VALUES (1, repeat('q', {_MIB + 1}))")
    assert stored.get("numberOfRecordsUpdated") == 1, (
        f"storing one row of {_MIB + 1} characters must report 1 record updated; got "
        f"{stored.get('numberOfRecordsUpdated')!r}"
    )
    measured = sql(f"SELECT length(body), md5(left(body, {_INSIDE})) FROM payload WHERE id = 1")
    stored_len = measured["records"][0][0].get("longValue")
    assert stored_len == _MIB + 1, (
        f"the stored body must be {_MIB + 1} characters; the database reports {stored_len!r}"
    )
    server_md5 = measured["records"][0][1].get("stringValue")

    inside = _cells(sql(f"SELECT left(body, {_INSIDE}) FROM payload WHERE id = 1"))
    assert len(inside) == 1 and len(inside[0]) == 1 and inside[0][0] == "q" * _INSIDE, (
        f"a one-cell result of {_INSIDE} characters is inside the 1 MB limit and must come back "
        f"whole; got cell sizes {_sizes(inside)!r}"
    )
    assert hashlib.md5(inside[0][0].encode()).hexdigest() == server_md5, (
        f"the returned cell must hash to the md5 the database computed for it, {server_md5!r}"
    )

    got = refusal_of(f"SELECT left(body, {_MIB}) FROM payload WHERE id = 1")
    assert got == want, (
        f"a one-cell result of exactly {_MIB} characters of text is over the limit once the "
        f"result carries anything besides the text, and must be refused with {want!r}; got {got!r}"
    )
    got = refusal_of("SELECT body FROM payload WHERE id = 1")
    assert got == want, (
        f"the whole {_MIB + 1}-character body must be refused with {want!r}; got {got!r}"
    )

    spread = sql(f"SELECT g, repeat('m', {_INSIDE_ROW_CHARS}) "
                 f"FROM generate_series(1, {_INSIDE_ROWS}) AS g ORDER BY g")
    shape = [(r[0].get("longValue"), len(r[1].get("stringValue") or ""))
             for r in spread.get("records") or []]
    assert shape == [(i, _INSIDE_ROW_CHARS) for i in range(1, _INSIDE_ROWS + 1)], (
        f"{_INSIDE_ROWS} rows of {_INSIDE_ROW_CHARS} characters are inside the limit and must all "
        f"come back in order; got (id, length) pairs {shape!r}"
    )
    got = refusal_of(f"SELECT g, repeat('m', {_OVER_ROW_CHARS}) "
                     f"FROM generate_series(1, {_OVER_ROWS}) AS g ORDER BY g")
    assert got == want, (
        f"{_OVER_ROWS} rows of {_OVER_ROW_CHARS} characters, each small, total more than 1 MB "
        f"and must be refused as one result set with {want!r}; got {got!r}"
    )

    still = sql("SELECT length(body) FROM payload WHERE id = 1")["records"][0][0].get("longValue")
    assert still == _MIB + 1, (
        f"refused reads must leave the stored row as it was, {_MIB + 1} characters; the "
        f"database now reports {still!r}"
    )


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteStatement refuses a result of exactly 1 MiB of text, and any result set over 1 MB
    even when each row is small, while a result under the limit returns whole and the stored
    oversized row stays intact.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.limitations.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.troubleshooting.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    net = ctx.network()

    subnet_group = ctx.unique_name("sim2real-rdsize-sng-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnet_group,
                               DBSubnetGroupDescription="sim2real result size limit",
                               SubnetIds=net.subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, subnet_group))

    engine = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)
    versions = engine.get("DBEngineVersions") or []
    assert versions, f"no default aurora-postgresql version is offered in {ctx.region!r}"

    cluster_id = ctx.unique_name("sim2real-rdsize-cl-")
    writer_id = ctx.unique_name("sim2real-rdsize-wr-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql",
        EngineVersion=versions[0]["EngineVersion"], DatabaseName=_DBNAME,
        MasterUsername=_ADMIN, ManageMasterUserPassword=True, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
        DBSubnetGroupName=subnet_group, BackupRetentionPeriod=1, DeletionProtection=False,
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, cluster_id, _DELETE_WAIT_S))
    rds.create_db_instance(
        DBInstanceIdentifier=writer_id, DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql", DBInstanceClass="db.serverless",
        PubliclyAccessible=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_writer(rds, writer_id, _DELETE_WAIT_S))

    # The writer and cluster are deleted inline as well: their deletes outlast the cleanup budget.
    try:
        _wait(lambda: _writer_status(rds, writer_id), lambda s: s == "available",
              _cap(ctx, _PROVISION_WAIT_S), f"writer {writer_id} available")
        cluster = _wait(lambda: _cluster_state(rds, cluster_id),
                        lambda c: c is not None and c["Status"] == "available"
                        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
                        _cap(ctx, _PROVISION_WAIT_S), f"cluster {cluster_id} available")
        assert cluster.get("HttpEndpointEnabled") is True, (
            f"the cluster was created with the Data API enabled; it reports "
            f"HttpEndpointEnabled={cluster.get('HttpEndpointEnabled')!r}"
        )
        cluster_arn = cluster["DBClusterArn"]
        secret_arn = cluster["MasterUserSecret"]["SecretArn"]

        # The first statement after provisioning may be refused while the endpoint warms up.
        pause = 2.0
        for attempt in range(10):
            try:
                data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                       database=_DBNAME, sql="SELECT 1")
                break
            except ClientError as exc:
                if attempt == 9:
                    raise AssertionError(
                        f"the Data API kept refusing SELECT 1: "
                        f"{exc.response['Error'].get('Code')!r}"
                    ) from exc
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

        _grade(data, cluster_arn, secret_arn)
    finally:
        try:
            _drop_writer(rds, writer_id, _cap(ctx, _DELETE_WAIT_S))
        finally:
            _drop_cluster(rds, cluster_id, _cap(ctx, _DELETE_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
