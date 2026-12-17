"""introspection-of-live-aurora-table-reports-columns-keys-and-optional-sdl."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "introspection-of-live-aurora-table-reports-columns-keys-and-optional-sdl"
GROUP = "data-plane"
SERVICES = ["appsync", "rds"]

_DB = "depot"
_TABLE = "parcels"
_INDEX = "parcels_label_idx"
_DDL = (
    f"CREATE TABLE {_TABLE} (parcel_id INTEGER PRIMARY KEY, label VARCHAR(24) NOT NULL, "
    "weight SMALLINT, shipped DATE, notes TEXT)"
)
# column -> (wrapped in NonNull, scalar name), from the guide's column-type table
_EXPECTED_FIELDS = {
    "parcel_id": (True, "Int"),
    "label": (True, "String"),
    "weight": (False, "Int"),
    "shipped": (False, "AWSDate"),
    "notes": (False, "String"),
}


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


def _all_models(appsync, introspection_id: str, with_sdl: bool) -> list:
    """Every discovered model, following nextToken."""
    models: list = []
    token = None
    for _ in range(20):
        kwargs = {"introspectionId": introspection_id, "includeModelsSDL": with_sdl}
        if token:
            kwargs["nextToken"] = token
        page = appsync.get_data_source_introspection(**kwargs)
        assert page["introspectionStatus"] == "SUCCESS", f"read of a finished job: {page!r}"
        result = page.get("introspectionResult") or {}
        models.extend(result.get("models") or [])
        token = result.get("nextToken")
        if not token:
            return models
    raise AssertionError("introspection result kept returning a nextToken")


def _shape(field_type: dict) -> tuple:
    """(non-null, kind, name) of a discovered field type, unwrapping one NonNull."""
    if field_type.get("kind") == "NonNull":
        inner = field_type.get("type") or {}
        return True, inner.get("kind"), inner.get("name")
    return False, field_type.get("kind"), field_type.get("name")


@tags(
    "axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """Introspecting a live Aurora PostgreSQL table reports each column's GraphQL type and
    nullability, the primary key and the secondary index; the SDL appears only when asked for.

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

    _run_sql(data, cluster_arn, secret_arn, _DDL)
    _run_sql(data, cluster_arn, secret_arn, f"CREATE INDEX {_INDEX} ON {_TABLE} (label)")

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

    plain = {m["name"]: m for m in _all_models(appsync, job, with_sdl=False)}
    assert _TABLE in plain, f"table {_TABLE!r} is not among the models {sorted(plain)!r}"
    model = plain[_TABLE]
    shapes = {f["name"]: _shape(f["type"]) for f in model["fields"]}
    expected = {c: (nn, "Scalar", name) for c, (nn, name) in _EXPECTED_FIELDS.items()}
    assert shapes == expected, (
        f"fields of {_TABLE!r} were {shapes!r}, expected {expected!r}; model {model!r}"
    )
    assert model["primaryKey"]["fields"] == ["parcel_id"], (
        f"primaryKey was {model.get('primaryKey')!r}, expected fields ['parcel_id']"
    )
    indexes = {i["name"]: i["fields"] for i in model.get("indexes") or []}
    assert indexes.get(_INDEX) == ["label"], (
        f"index {_INDEX!r} on ['label'] missing from indexes {model.get('indexes')!r}"
    )
    assert model.get("sdl") is None, (
        f"includeModelsSDL=false still returned an sdl: {model.get('sdl')!r}"
    )

    with_sdl = {m["name"]: m for m in _all_models(appsync, job, with_sdl=True)}
    sdl = with_sdl[_TABLE].get("sdl")
    assert isinstance(sdl, str) and sdl.startswith(f"type {_TABLE}"), (
        f"includeModelsSDL=true gave sdl {sdl!r}, expected a type {_TABLE!r} definition"
    )
    lines = {ln.strip() for ln in sdl.splitlines() if ":" in ln}
    wanted = {f"{c}: {name}{'!' if nn else ''}" for c, (nn, name) in _EXPECTED_FIELDS.items()}
    assert lines == wanted, f"sdl field lines were {sorted(lines)!r}, expected {sorted(wanted)!r}"
    assert "@" not in sdl, f"the sdl carries a directive: {sdl!r}"
    assert {k: v for k, v in with_sdl[_TABLE].items() if k != "sdl"} == model, (
        f"asking for the sdl changed the rest of the model: {with_sdl[_TABLE]!r} vs {model!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
