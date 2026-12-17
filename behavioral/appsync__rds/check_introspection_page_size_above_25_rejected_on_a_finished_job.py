"""introspection-page-size-above-25-rejected-on-a-finished-job."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "introspection-page-size-above-25-rejected-on-a-finished-job"
GROUP = "data-plane"
SERVICES = ["appsync", "rds"]

_DB = "depot"
_TABLES = ("parcels", "crates")
_DDL = (
    "CREATE TABLE parcels (parcel_id INTEGER PRIMARY KEY, label VARCHAR(24) NOT NULL)",
    "CREATE TABLE crates (crate_id INTEGER PRIMARY KEY, bay SMALLINT)",
)


def _teardown(undo, *gone_codes: str):
    """A cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _cap(ctx, seconds: float) -> float:
    """``seconds``, shortened so a wait ends before the runner's own budget does."""
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _await_absent(ctx, describe, gone_code: str, label: str, seconds: float) -> None:
    """Poll ``describe`` until it raises ``gone_code``; raise if the resource outlives the wait."""
    end = time.monotonic() + _cap(ctx, seconds)
    pause = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == gone_code:
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{label} still exists after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_cluster(ctx, rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _await_absent(
        ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
        "DBClusterNotFoundFault", "the Aurora cluster", 900,
    )


def _remove_instance(ctx, rds, instance_id: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _await_absent(
        ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
        "DBInstanceNotFound", "the Aurora writer", 900,
    )


def _await_writer(ctx, rds, instance_id: str) -> None:
    end = time.monotonic() + _cap(ctx, 1200)
    pause = 2.0
    while True:
        state = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ]
        if state == "available":
            return
        if time.monotonic() > end:
            raise AssertionError(f"the Aurora writer never became available; last {state!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _run_sql(data, cluster_arn: str, secret_arn: str, statement: str) -> None:
    """ExecuteStatement, retried while the Data API of a new cluster is still coming up."""
    for attempt in range(10):
        try:
            data.execute_statement(
                resourceArn=cluster_arn, secretArn=secret_arn, database=_DB, sql=statement
            )
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("DatabaseResumingException", "BadRequestException") or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))


def _finished(ctx, appsync, introspection_id: str) -> dict:
    """Poll GetDataSourceIntrospection until the job leaves PROCESSING."""
    end = time.monotonic() + _cap(ctx, 300)
    while True:
        got = appsync.get_data_source_introspection(introspectionId=introspection_id)
        if got["introspectionStatus"] != "PROCESSING":
            return got
        if time.monotonic() > end:
            raise AssertionError(f"introspection still PROCESSING: {got!r}")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _names(page: dict) -> list:
    return [m["name"] for m in (page.get("introspectionResult") or {}).get("models") or []]


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A finished introspection of a live Aurora database pages its models one at a time at
    maxResults 1, serves 25, and refuses 26 with BadRequestException while the job stays SUCCESS.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/rds-introspection.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    appsync = ctx.client("appsync")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    owner = "depotadmin"
    password = "Dp" + secrets.token_hex(16)
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-introspect-sec-"),
        SecretString=json.dumps({"username": owner, "password": password}),
        Tags=tag,
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    group = ctx.unique_name("sim2real-introspect-sng-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real introspection",
        SubnetIds=ctx.network().subnet_ids, Tags=tag,
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"
    ))

    cluster_id = ctx.unique_name("sim2real-introspect-").lower().replace("_", "-")[:58]
    engine_version = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True
    )["DBEngineVersions"][0]["EngineVersion"]
    cluster_arn = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql", EngineVersion=engine_version,
        MasterUsername=owner, MasterUserPassword=password, DatabaseName=_DB,
        EnableHttpEndpoint=True, DBSubnetGroupName=group, StorageEncrypted=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1}, Tags=tag,
    )["DBCluster"]["DBClusterArn"]
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rds, cluster_id))

    writer = f"{cluster_id[:56]}-w"
    rds.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql", DBInstanceClass="db.serverless",
        PubliclyAccessible=False, Tags=tag,
    )
    ctx.on_cleanup(lambda: _remove_instance(ctx, rds, writer))
    _await_writer(ctx, rds, writer)

    for statement in _DDL:
        _run_sql(data, cluster_arn, secret_arn, statement)

    started = appsync.start_data_source_introspection(
        rdsDataApiConfig={"resourceArn": cluster_arn, "secretArn": secret_arn, "databaseName": _DB}
    )
    job = started["introspectionId"]
    assert started["introspectionStatus"] in ("PROCESSING", "SUCCESS"), (
        f"a new introspection started as {started['introspectionStatus']!r}"
    )
    done = _finished(ctx, appsync, job)
    assert done["introspectionStatus"] == "SUCCESS", (
        f"introspection of a reachable database ended {done['introspectionStatus']!r}: "
        f"{done.get('introspectionStatusDetail')!r}"
    )

    first = appsync.get_data_source_introspection(introspectionId=job, maxResults=1)
    token = (first.get("introspectionResult") or {}).get("nextToken")
    assert len(_names(first)) == 1 and token, (
        f"maxResults=1 should give one model and a nextToken: {first.get('introspectionResult')!r}"
    )
    second = appsync.get_data_source_introspection(
        introspectionId=job, maxResults=1, nextToken=token
    )
    paged = _names(first) + _names(second)
    assert len(_names(second)) == 1 and set(_TABLES) <= set(paged), (
        f"paging one model at a time yielded {paged!r}, expected both of {_TABLES!r}"
    )

    widest = appsync.get_data_source_introspection(introspectionId=job, maxResults=25)
    assert set(_TABLES) <= set(_names(widest)), (
        f"maxResults=25 listed {_names(widest)!r}, expected {_TABLES!r} among them"
    )

    got = _refusal(lambda: appsync.get_data_source_introspection(introspectionId=job, maxResults=26))
    assert got == (
        "BadRequestException", "maxResults must be greater than 0 and less than or equal to 25."
    ), f"maxResults=26 on a finished job answered {got!r}"

    after = appsync.get_data_source_introspection(introspectionId=job, maxResults=25)
    assert after["introspectionStatus"] == "SUCCESS" and _names(after) == _names(widest), (
        f"after the refusal the job read {after['introspectionStatus']!r} with {_names(after)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
