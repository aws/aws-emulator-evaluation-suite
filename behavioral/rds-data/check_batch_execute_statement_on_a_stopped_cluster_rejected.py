"""batch-execute-statement-on-a-stopped-cluster-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-execute-statement-on-a-stopped-cluster-rejected'
GROUP = 'rejection'
SERVICES = ['rds-data']

_DB = "parity"
_ADMIN = "parityadmin"

# Aurora creates a cluster in minutes and a serverless writer in up to about 15; these bound each
# wait and lift the check's budget to the heavy-service tier.
_CLUSTER_WAIT_S = 900
_WRITER_WAIT_S = 1200
_GONE_WAIT_S = 900


def _wait_for(read, done, timeout_s, what):
    """Read until done(value) holds, backing off from 2 s to 30 s; raises at the deadline."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_when_free(delete, busy, gone):
    """Run delete(), waiting out a busy state with at most 10 backed-off attempts."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _subnet_group(ctx, rds, resource_tags):
    name = ctx.unique_name("rdsdata-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="Data API cluster subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=resource_tags,
    )
    ctx.on_cleanup(lambda: _delete_when_free(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        "InvalidDBSubnetGroupStateFault", "DBSubnetGroupNotFoundFault"))
    return name


def _drop_cluster(rds, ident):
    _delete_when_free(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        "InvalidDBClusterStateFault", "DBClusterNotFoundFault")
    _wait_for(lambda: _cluster(rds, ident), lambda c: c is None, _GONE_WAIT_S,
              f"deletion of cluster {ident}")


def _drop_writer(rds, ident):
    _delete_when_free(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True),
        "InvalidDBInstanceState", "DBInstanceNotFound")
    _wait_for(lambda: _instance(rds, ident), lambda i: i is None, _GONE_WAIT_S,
              f"deletion of writer {ident}")


def _data_api_cluster(ctx, rds, resource_tags):
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on and no instance yet.

    Returns (cluster identifier, cluster ARN, managed secret ARN).
    """
    group = _subnet_group(ctx, rds, resource_tags)
    ident = ctx.unique_name("rdsdata-")
    rds.create_db_cluster(
        DBClusterIdentifier=ident,
        Engine="aurora-postgresql",
        MasterUsername=_ADMIN,
        ManageMasterUserPassword=True,
        DatabaseName=_DB,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        DBSubnetGroupName=group,
        Tags=resource_tags,
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, ident))
    ready = _wait_for(
        lambda: _cluster(rds, ident),
        lambda c: c is not None and c["Status"] == "available"
        and (c.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        _CLUSTER_WAIT_S, f"cluster {ident} available with an active managed secret")
    assert ready.get("HttpEndpointEnabled") is True, (
        f"EnableHttpEndpoint=True must leave HttpEndpointEnabled true; got "
        f"{ready.get('HttpEndpointEnabled')!r}")
    arn = ready["DBClusterArn"]
    assert arn == f"arn:aws:rds:{ctx.region}:{ctx.account}:cluster:{ident}", (
        f"DBClusterArn must name the cluster in this account and Region; got {arn!r}")
    secret = ready["MasterUserSecret"]["SecretArn"]
    secret_prefix = f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
    assert re.fullmatch(re.escape(secret_prefix) + r"[A-Za-z0-9/_+=.@!-]+", secret), (
        f"the managed secret must be a Secrets Manager ARN in this account and Region; "
        f"got {secret!r}")
    return ident, arn, secret


def _add_writer(ctx, rds, cluster_ident, resource_tags):
    ident = ctx.unique_name("rdsdata-w-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        DBClusterIdentifier=cluster_ident,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=resource_tags,
    )
    ctx.on_cleanup(lambda: _drop_writer(rds, ident))
    _wait_for(lambda: _instance(rds, ident),
              lambda i: i is not None and i["DBInstanceStatus"] == "available",
              _WRITER_WAIT_S, f"writer {ident} available")
    return ident


# Refusals a writer answers while it is still coming up; any other code is raised at once.
_WARMING_CODES = frozenset({"BadRequestException", "DatabaseResumingException",
                            "DatabaseUnavailableException", "InvalidResourceStateException"})


def _first_statement(data, arn, secret):
    """SELECT 1 through the Data API, retried at most 10 times while a new writer warms up."""
    pause = 2.0
    for attempt in range(10):
        try:
            out = data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB,
                                         sql="SELECT 1")
            assert out["records"] == [[{"longValue": 1}]], f"SELECT 1 answered {out!r}"
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING_CODES or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refused(call):
    """(code, message, HTTP status) of the refusal call() raises; an acceptance raises."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"][
            "HTTPStatusCode"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {out!r}")


_STOP_WAIT_S = 900
_START_WAIT_S = 1200


def _running_again(rds, ident):
    """Bring a stopped cluster back so its writer and the cluster itself can be deleted."""
    state = _wait_for(lambda: _cluster(rds, ident),
                      lambda c: c is None or c["Status"] in ("available", "stopped"),
                      _STOP_WAIT_S, f"cluster {ident} settled")
    if state is None or state["Status"] == "available":
        return
    rds.start_db_cluster(DBClusterIdentifier=ident)
    _wait_for(lambda: _cluster(rds, ident),
              lambda c: c is not None and c["Status"] == "available",
              _START_WAIT_S, f"cluster {ident} restarted")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchExecuteStatement on a stopped Aurora cluster is refused and writes nothing; once the
    cluster is started again the identical batch lands every row."""
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    resource_tags = [{"Key": "purpose", "Value": "batch-refused-on-stopped-cluster"}]
    cluster_id, arn, secret = _data_api_cluster(ctx, rds, resource_tags)
    writer_id = _add_writer(ctx, rds, cluster_id, resource_tags)
    resource_id = _instance(rds, writer_id)["DbiResourceId"]
    assert re.fullmatch(r"db-[A-Z0-9]{26}", resource_id), (
        f"DbiResourceId must be db- and 26 upper-case alphanumerics; got {resource_id!r}")
    _first_statement(data, arn, secret)

    def sql(text):
        return data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB, sql=text)

    def batch(ids):
        return lambda: data.batch_execute_statement(
            resourceArn=arn, secretArn=secret, database=_DB,
            sql="INSERT INTO stop_probe (id, reading) VALUES (:id, :reading)",
            parameterSets=[[{"name": "id", "value": {"longValue": n}},
                            {"name": "reading", "value": {"doubleValue": n * 1.5}}]
                           for n in ids])

    def ids():
        return [r[0]["longValue"] for r in sql("SELECT id FROM stop_probe ORDER BY id")["records"]]

    sql("CREATE TABLE stop_probe (id int PRIMARY KEY, reading double precision)")
    first = batch([1, 2])()
    assert len(first["updateResults"]) == 2, f"the control batch must run both sets: {first!r}"
    assert ids() == [1, 2], f"the control batch must land ids 1 and 2; got {ids()!r}"

    ctx.on_cleanup(lambda: _running_again(rds, cluster_id))
    rds.stop_db_cluster(DBClusterIdentifier=cluster_id)
    _wait_for(lambda: _cluster(rds, cluster_id),
              lambda c: c is not None and c["Status"] == "stopped",
              _STOP_WAIT_S, f"cluster {cluster_id} stopped")

    code, message, status = _refused(batch([3, 4]))
    assert (code, status) == ("InvalidResourceStateException", 400), (
        f"a batch against a stopped cluster must be refused as InvalidResourceStateException "
        f"(400); got {code!r} ({status!r}): {message!r}")
    assert message == (
        f"The instance {resource_id} is in stopped state. Please start the instance and try "
        f"again once the instance is available."), (
        f"the refusal must name the writer's DbiResourceId and say it is stopped; "
        f"got {message!r}")

    rds.start_db_cluster(DBClusterIdentifier=cluster_id)
    _wait_for(lambda: _cluster(rds, cluster_id),
              lambda c: c is not None and c["Status"] == "available",
              _START_WAIT_S, f"cluster {cluster_id} restarted")
    _first_statement(data, arn, secret)
    assert ids() == [1, 2], f"the refused batch must have written nothing; got {ids()!r}"

    again = batch([3, 4])()
    assert len(again["updateResults"]) == 2, f"the replayed batch must run both sets: {again!r}"
    assert ids() == [1, 2, 3, 4], f"the replayed batch must land ids 3 and 4; got {ids()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
