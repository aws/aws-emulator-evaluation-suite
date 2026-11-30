"""execute-statement-on-cluster-without-instance-rejected-until-writer-added."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-statement-on-cluster-without-instance-rejected-until-writer-added"
GROUP = "data-plane"
SERVICES = ["rds-data"]

# Provisioning a cluster and its writer takes many minutes on real AWS.
_PROVISION_BUDGET_S = 1800
_UNSETTLED = {"creating", "modifying", "backing-up", "configuring-enhanced-monitoring"}
_DATABASE = "parcels"
_TAG = [{"Key": "purpose", "Value": "cluster-without-writer"}]
_TABLE = "parcel_events"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises AssertionError instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _poll(read, done, what: str, budget_s: float, interval_s: float = 2.0):
    """Read until ``done(value)``, backing off from ``interval_s`` to 20 s; raises naming the
    last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)
        interval_s = min(interval_s * 1.5, 20.0)


def _gone(read, not_found: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ``not_found``, backing off from 2 s to 20 s."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still present after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _delete_group_when_free(ec2, group_id: str, budget_s: float) -> None:
    """Delete a security group once the network interfaces RDS placed in it are released."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError(f"security group still in use after {budget_s:.0f}s")


def _until_ready(data, cluster_arn: str, secret_arn: str) -> None:
    """Retry one SELECT 1 while the new writer is still joining the Data API (at most 10 tries)."""
    waiting = {
        "DatabaseResumingException",
        "DatabaseUnavailableException",
        "DatabaseNotFoundException",
        "HttpEndpointNotEnabledException",
    }
    delay = 2.0
    for attempt in range(10):
        try:
            data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DATABASE, sql="SELECT 1")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait bounded by ``cap_s`` and by the time the check has left minus its cleanup reserve."""
    left = ctx.time_left()
    return cap_s if left is None else max(60.0, min(cap_s, left - reserve_s))


def _tables(data, cluster_arn: str, secret_arn: str) -> list[str]:
    rows = data.execute_statement(
        resourceArn=cluster_arn,
        secretArn=secret_arn,
        database=_DATABASE,
        sql="SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
    )["records"]
    return [row[0]["stringValue"] for row in rows]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A statement sent to an available cluster that has no DB instance is refused with
    DatabaseNotFoundException naming the cluster, and runs once a writer instance is added.

    Reference: https://docs.aws.amazon.com/rdsdataservice/latest/APIReference/API_ExecuteStatement.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    sm = ctx.client("secretsmanager")
    data = ctx.client("rds-data")
    net = ctx.network()
    base = ctx.unique_name("nwr-")
    cluster_id = f"{base}-cl"
    instance_id = f"{base}-w1"
    password = f"Pw{base.replace('-', '')[-20:]}7q"

    group_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="data api cluster, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group_when_free(ec2, gid, 900))

    subnet_group = f"{base}-sng"
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="data api cluster",
        SubnetIds=list(net.subnet_ids),
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=subnet_group: rds.delete_db_subnet_group(DBSubnetGroupName=n),
            "DBSubnetGroupNotFoundFault",
        )
    )

    secret_arn = sm.create_secret(
        Name=f"{base}-cred",
        SecretString=json.dumps({"username": "parcel_admin", "password": password}),
        Tags=_TAG,
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=secret_arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="parcel_admin",
        MasterUserPassword=password,
        DatabaseName=_DATABASE,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[group_id],
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
        StorageEncrypted=True,
        DeletionProtection=False,
        Tags=_TAG,
    )

    def _drop_cluster(cid=cluster_id):
        rds.delete_db_cluster(DBClusterIdentifier=cid, SkipFinalSnapshot=True)
        _gone(lambda: rds.describe_db_clusters(DBClusterIdentifier=cid), "DBClusterNotFoundFault", 900)

    ctx.on_cleanup(_teardown(_drop_cluster, "DBClusterNotFoundFault"))

    cluster = _poll(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available" and c.get("HttpEndpointEnabled") is True,
        "cluster available with its HTTP endpoint",
        _budget(ctx, _PROVISION_BUDGET_S / 2, 900.0),
    )
    cluster_arn = cluster["DBClusterArn"]
    assert cluster["DBClusterMembers"] == [], (
        f"the cluster was created without instances but lists {len(cluster['DBClusterMembers'])} "
        f"member(s)"
    )

    create_sql = f"CREATE TABLE {_TABLE} (id BIGINT PRIMARY KEY)"
    refused = _refusal(
        lambda: data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DATABASE, sql=create_sql)
    )
    got = (refused.response["Error"]["Code"], refused.response["Error"]["Message"])
    assert got == ("DatabaseNotFoundException", f"Cannot find DBInstance in DBCluster {cluster_arn}."), (
        f"a statement on a cluster with no instance must be DatabaseNotFoundException naming the "
        f"cluster ARN; got code {got[0]!r} with a {len(got[1])}-character message"
    )
    status = refused.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 404, f"the no-instance refusal must be HTTP 404; got {status!r}"

    # Restore the one missing thing: a writer instance.
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        DBInstanceClass="db.serverless",
        Engine="aurora-postgresql",
        PubliclyAccessible=False,
        Tags=_TAG,
    )

    def _drop_instance(iid=instance_id):
        # An instance still being created refuses deletion; wait until it settles first.
        _poll(
            lambda: rds.describe_db_instances(DBInstanceIdentifier=iid)["DBInstances"][0][
                "DBInstanceStatus"
            ],
            lambda s: s not in _UNSETTLED,
            "writer instance settled for deletion",
            1200,
        )
        rds.delete_db_instance(DBInstanceIdentifier=iid)
        _gone(lambda: rds.describe_db_instances(DBInstanceIdentifier=iid), "DBInstanceNotFound", 900)

    ctx.on_cleanup(_teardown(_drop_instance, "DBInstanceNotFound"))

    _poll(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda s: s == "available",
        "writer instance available",
        _budget(ctx, _PROVISION_BUDGET_S - 600, 600.0),
    )

    _until_ready(data, cluster_arn, secret_arn)

    # The refused CREATE TABLE left nothing behind.
    before = _tables(data, cluster_arn, secret_arn)
    assert _TABLE not in before, (
        f"the refused CREATE TABLE must not have run; public tables are {before!r}"
    )

    # The identical call now runs, and its table is visible to an independent read.
    data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=_DATABASE, sql=create_sql)
    after = _tables(data, cluster_arn, secret_arn)
    assert after == sorted(before + [_TABLE]), (
        f"after the restored CREATE TABLE public tables must be {sorted(before + [_TABLE])!r}; "
        f"they are {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
