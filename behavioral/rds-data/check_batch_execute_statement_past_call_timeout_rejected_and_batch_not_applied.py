"""batch-execute-statement-past-call-timeout-rejected-and-batch-not-applied."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-execute-statement-past-call-timeout-rejected-and-batch-not-applied"
GROUP = "data-plane"
SERVICES = ["rds-data"]

# Provisioning a cluster and its writer takes many minutes on real AWS.
_PROVISION_BUDGET_S = 1800
_UNSETTLED = {"creating", "modifying", "backing-up", "configuring-enhanced-monitoring"}
_DATABASE = "ledger"
_TAG = [{"Key": "purpose", "Value": "batch-call-timeout"}]
_TABLE = "ledger_rows"
# Each parameter set sleeps for its own :pause seconds before its row is inserted.
_INSERT = f"INSERT INTO {_TABLE} (id) SELECT :id FROM (SELECT pg_sleep(:pause)) AS wait"
# Longer than the Data API's documented 45 s synchronous call limit.
_SLOW_PAUSE_S = 70.0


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


def _ids(data, cluster_arn: str, secret_arn: str) -> list[int]:
    rows = data.execute_statement(
        resourceArn=cluster_arn, secretArn=secret_arn, database=_DATABASE, sql=f"SELECT id FROM {_TABLE} ORDER BY id"
    )["records"]
    return [row[0]["longValue"] for row in rows]


def _live_inserts(data, cluster_arn: str, secret_arn: str) -> int:
    """How many other backends are still executing an INSERT into the table."""
    rows = data.execute_statement(
        resourceArn=cluster_arn,
        secretArn=secret_arn,
        database=_DATABASE,
        sql=(
            "SELECT count(*) FROM pg_stat_activity WHERE state = 'active' "
            f"AND pid <> pg_backend_pid() AND query LIKE 'INSERT INTO {_TABLE} %'"
        ),
    )["records"]
    return rows[0][0]["longValue"]


def _param_sets(ids_and_pauses):
    return [
        [
            {"name": "id", "value": {"longValue": row_id}},
            {"name": "pause", "value": {"doubleValue": pause}},
        ]
        for row_id, pause in ids_and_pauses
    ]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A batch whose statement outruns the 45 s call limit fails with StatementTimeoutException,
    and none of its parameter sets is applied, while the same batch without the pause commits.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api-timeouts.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    sm = ctx.client("secretsmanager")
    # The read timeout outlasts the 45 s call limit so the service's answer, not the SDK's, ends it.
    data = ctx.client(
        "rds-data", config=Config(read_timeout=120, retries={"max_attempts": 1, "mode": "standard"})
    )
    net = ctx.network()
    base = ctx.unique_name("bto-")
    cluster_id = f"{base}-cl"
    instance_id = f"{base}-w1"
    password = f"Pw{base.replace('-', '')[-20:]}9x"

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
        SecretString=json.dumps({"username": "ledger_admin", "password": password}),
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
        MasterUsername="ledger_admin",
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
        interval_s=2.0,
    )
    cluster = _poll(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available" and c.get("HttpEndpointEnabled") is True,
        "cluster available with its HTTP endpoint",
        300,
    )
    cluster_arn = cluster["DBClusterArn"]
    _until_ready(data, cluster_arn, secret_arn)

    data.execute_statement(
        resourceArn=cluster_arn,
        secretArn=secret_arn,
        database=_DATABASE,
        sql=f"CREATE TABLE {_TABLE} (id BIGINT PRIMARY KEY)",
    )

    # Positive control: three parameter sets with no pause commit together.
    control = data.batch_execute_statement(
        resourceArn=cluster_arn,
        secretArn=secret_arn,
        database=_DATABASE,
        sql=_INSERT,
        parameterSets=_param_sets([(1, 0.0), (2, 0.0), (3, 0.0)]),
    )
    assert len(control["updateResults"]) == 3, (
        f"the control batch of 3 parameter sets reported {len(control['updateResults'])} results"
    )
    assert _ids(data, cluster_arn, secret_arn) == [1, 2, 3], (
        f"after the control batch the table holds {_ids(data, cluster_arn, secret_arn)!r}, "
        f"expected [1, 2, 3]"
    )

    # The broken thing: the middle parameter set sleeps past the call limit.
    started = time.monotonic()
    refused = _refusal(
        lambda: data.batch_execute_statement(
            resourceArn=cluster_arn,
            secretArn=secret_arn,
            database=_DATABASE,
            sql=_INSERT,
            parameterSets=_param_sets([(11, 0.0), (12, _SLOW_PAUSE_S), (13, 0.0)]),
        )
    )
    got = (refused.response["Error"]["Code"], refused.response["Error"]["Message"])
    assert got == ("StatementTimeoutException", "canceling statement due to statement timeout"), (
        f"a batch outrunning the call limit must be StatementTimeoutException with the engine's "
        f"cancellation message; got {got!r}"
    )
    status = refused.response["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the timeout refusal must be HTTP 400; got {status!r}"

    # No row of the cancelled batch exists, not even the fast first one; the control rows remain.
    after = _ids(data, cluster_arn, secret_arn)
    assert after == [1, 2, 3], (
        f"after the timed-out batch the table must still hold only [1, 2, 3]; it holds {after!r}"
    )
    # The engine holds no live backend for the cancelled batch once the refusal is returned.
    live = _live_inserts(data, cluster_arn, secret_arn)
    assert live == 0, (
        f"after the timeout refusal no backend may still run the batch's INSERT; {live} still do"
    )
    # An absence with no event to poll: the table is re-read until the slow parameter set's whole
    # pause, counted from the call start, has passed, however early the refusal arrived.
    while True:
        late = _ids(data, cluster_arn, secret_arn)
        assert late == [1, 2, 3], (
            f"while the slow pause would still run the table must hold [1, 2, 3]; it holds "
            f"{late!r}"
        )
        if time.monotonic() > started + _SLOW_PAUSE_S + 10.0:
            break
        time.sleep(5)

    # Restore: the identical batch with the pause removed commits all three rows.
    restored = data.batch_execute_statement(
        resourceArn=cluster_arn,
        secretArn=secret_arn,
        database=_DATABASE,
        sql=_INSERT,
        parameterSets=_param_sets([(11, 0.0), (12, 0.0), (13, 0.0)]),
    )
    assert len(restored["updateResults"]) == 3, (
        f"the restored batch reported {len(restored['updateResults'])} results, expected 3"
    )
    final = _ids(data, cluster_arn, secret_arn)
    assert final == [1, 2, 3, 11, 12, 13], (
        f"after the restored batch the table must hold [1, 2, 3, 11, 12, 13]; it holds {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
