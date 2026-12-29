"""secret-resource-policy-deny-blocks-batch-execute-statement-until-removed."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secret-resource-policy-deny-blocks-batch-execute-statement-until-removed"
GROUP = "permissions"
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


_TABLE = "entries"


def _ids(data, cluster_arn, secret_arn):
    out = data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                                 sql=f"SELECT id FROM {_TABLE} ORDER BY id")
    return [row[0]["longValue"] for row in out["records"]]


def _reachable(data, cluster_arn, secret_arn):
    """True when a read through the secret succeeds, False when the secret is denied."""
    try:
        data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB, sql="SELECT 1")
        return True
    except ClientError as exc:
        if _code(exc) == "AccessDeniedException":
            return False
        raise


def _drop_policy(sm, arn):
    try:
        sm.delete_resource_policy(SecretId=arn)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A secret resource policy denying secretsmanager:GetSecretValue makes BatchExecuteStatement
    through that secret fail with AccessDeniedException and write nothing, until the policy is deleted.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.access.html"""
    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    cluster_arn, secret_arn = _database(ctx, rds, sm, data)
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DB,
                           sql=f"CREATE TABLE {_TABLE} (id int PRIMARY KEY)")
    insert = f"INSERT INTO {_TABLE} (id) VALUES (:id)"

    def batch(ids):
        return data.batch_execute_statement(
            resourceArn=cluster_arn, secretArn=secret_arn, database=_DB, sql=insert,
            parameterSets=[[{"name": "id", "value": {"longValue": i}}] for i in ids])

    batch([1])
    assert _ids(data, cluster_arn, secret_arn) == [1], "the batch through the readable secret must insert id 1"

    partition = secret_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "NoDataApiRead", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
    sm.put_resource_policy(SecretId=secret_arn, ResourcePolicy=json.dumps(policy))
    ctx.on_cleanup(lambda a=secret_arn: _drop_policy(sm, a))
    _until(lambda: _reachable(data, cluster_arn, secret_arn), lambda ok: ok is False,
           "the resource policy denying the secret", _cap(ctx, 300))

    denied = _refusal(lambda: batch([2, 3]))
    sm_reason = (f"User: {caller} is not authorized to perform: secretsmanager:GetSecretValue on "
                 f"resource: {secret_arn} with an explicit deny in a resource-based policy")
    want = ("AccessDeniedException", f"Failed to fetch secret {secret_arn}: {sm_reason}")
    assert denied == want, f"the batch through the denied secret must be refused with {want!r}; got {denied!r}"
    direct = _refusal(lambda: sm.get_secret_value(SecretId=secret_arn))
    assert direct == ("AccessDeniedException", sm_reason), (
        f"Secrets Manager itself must refuse GetSecretValue with the same reason; got {direct!r}")

    sm.delete_resource_policy(SecretId=secret_arn)
    _until(lambda: _reachable(data, cluster_arn, secret_arn), lambda ok: ok is True,
           "the secret readable again after DeleteResourcePolicy", _cap(ctx, 300))
    stored = _ids(data, cluster_arn, secret_arn)
    assert stored == [1], f"the refused batch must have written nothing; the table holds {stored!r}"
    again = batch([2, 3])
    assert len(again["updateResults"]) == 2, f"the identical batch must now succeed; got {again['updateResults']!r}"
    final = _ids(data, cluster_arn, secret_arn)
    assert final == [1, 2, 3], f"the repeated batch must insert ids 2 and 3; the table holds {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
