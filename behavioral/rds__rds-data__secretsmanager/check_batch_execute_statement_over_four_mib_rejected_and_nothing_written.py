"""batch-execute-statement-over-four-mib-rejected-and-nothing-written."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-over-four-mib-rejected-and-nothing-written"
GROUP = "limits"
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


_TABLE = "blobs"
_KIB = 1024
# The 4 MiB bound counts headers and JSON framing, so the two requests sit 256 KiB either side of it.
_UNDER = 960 * _KIB
_OVER = 1088 * _KIB
_LIMIT = 4 * 1024 * _KIB
_TOO_LARGE = ("413", f"HTTP content length exceeded {_LIMIT} bytes.")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchExecuteStatement request over 4 MiB is refused with HTTP 413 and none of its parameter
    sets is written, while the same four-set batch just under the bound inserts all four rows.
    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_BatchExecuteStatement.html"""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    cluster_arn, secret_arn = _database(ctx, rds, sm, data)

    def sql(stmt, **kw):
        return data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                                      sql=stmt, **kw)

    sql(f"CREATE TABLE {_TABLE} (id int PRIMARY KEY, body text NOT NULL)")
    insert = f"INSERT INTO {_TABLE} (id, body) VALUES (:id, :body)"

    def sets(ids, size):
        return [[{"name": "id", "value": {"longValue": i}},
                 {"name": "body", "value": {"stringValue": chr(ord("a") + i % 26) * size}}]
                for i in ids]

    small = data.batch_execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                         database=_DB, sql=insert,
                                         parameterSets=sets([1, 2, 3, 4], _UNDER))
    assert len(small["updateResults"]) == 4, (
        f"a batch under 4 MiB must report four update results; got {small['updateResults']!r}")

    status = {}

    def oversized():
        try:
            return data.batch_execute_statement(resourceArn=cluster_arn, secretArn=secret_arn,
                                                database=_DB, sql=insert,
                                                parameterSets=sets([11, 12, 13, 14], _OVER))
        except ClientError as exc:
            status["http"] = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            raise

    refused = _refusal(oversized)
    assert refused == _TOO_LARGE, f"a batch over 4 MiB must be refused with {_TOO_LARGE!r}; got {refused!r}"
    assert status.get("http") == 413, f"the oversized batch must answer HTTP 413; got {status.get('http')!r}"

    stored = [(r[0]["longValue"], r[1]["longValue"])
              for r in sql(f"SELECT id, length(body) FROM {_TABLE} ORDER BY id")["records"]]
    expected = [(i, _UNDER) for i in (1, 2, 3, 4)]
    assert stored == expected, (
        f"only the four rows of the batch under the bound may exist, each {_UNDER} characters; "
        f"expected {expected!r}, got {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
