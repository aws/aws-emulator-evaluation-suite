"""reviewed-glue-migration-holds-for-review-then-cancels."""
from __future__ import annotations

import io
import json
import re
import time

import pyarrow as pa
import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reviewed-glue-migration-holds-for-review-then-cancels"
GROUP = "table-migration"
SERVICES = ["s3tables"]

_MIGRATION_ID = re.compile(r"^[a-z0-9-]+$")
_ENDED = {"succeeded", "failed", "cancelled"}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 45.0))


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _parquet_rows() -> bytes:
    table = pa.table(
        {"id": pa.array([1, 2, 3], pa.int32()), "label": pa.array(["red", "green", "blue"])}
    )
    buf = io.BytesIO()
    pq.write_table(table, buf, compression="snappy")
    return buf.getvalue()


def _poll_state(s3t, migration_id: str, want: str, budget_s: float) -> dict:
    """GetTableMigration until ``want``; a different ended state fails at once with its reason."""
    deadline = time.monotonic() + budget_s
    while True:
        got = s3t.get_table_migration(migrationId=migration_id)
        if got["state"] == want:
            return got
        if got["state"] in _ENDED:
            raise AssertionError(
                f"migration ended {got['state']!r} while waiting for {want!r}: "
                f"failureReason={got.get('failureReason')!r}"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"migration still {got['state']!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(2)


def _cancel_until_ended(ctx, s3t, migration_id: str) -> None:
    """Cancel a migration that has not ended and wait until it has, so its role outlives it."""
    state = s3t.get_table_migration(migrationId=migration_id)["state"]
    if state not in _ENDED and state != "cancelling":
        s3t.update_table_migration(migrationId=migration_id, requestedState="cancelled")
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, (240.0 if left is None else left) - 10.0)
    while True:
        if s3t.get_table_migration(migrationId=migration_id)["state"] in _ENDED:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"migration {migration_id!r} had not ended when cleanup ran out of time")
        time.sleep(2)


def _list_migrations(s3t, **scope) -> list:
    rows, token = [], None
    for _ in range(50):
        kwargs = dict(scope, **({"nextToken": token} if token else {}))
        page = s3t.list_table_migrations(**kwargs)
        rows.extend(page["migrations"])
        token = page.get("nextToken")
        if not token:
            return rows
    raise AssertionError("ListTableMigrations kept returning a nextToken after 50 pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A migration started with reviewMigrationPlan waits in pendingReview with a valid plan, has
    created its destination table, is listed under its table, and ends cancelled once cancelled.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-migrate-running.html
    """
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3t = ctx.client("s3tables")

    bucket = ctx.unique_name("sim2real-behav-migsrc-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="rows/part-00000.parquet", Body=_parquet_rows())

    database = ctx.unique_name("sim2real_behav_migdb_")
    source_table = "colours"
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": source_table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"EXTERNAL": "TRUE", "classification": "parquet"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"}],
                "Location": f"s3://{bucket}/rows/",
                "InputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"
                },
            },
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_table(DatabaseName=database, Name=source_table),
            "EntityNotFoundException",
        )
    )

    table_bucket = ctx.unique_name("sim2real-behav-migdst-")
    tb_arn = s3t.create_table_bucket(name=table_bucket)["arn"]
    ctx.on_cleanup(_teardown(lambda: s3t.delete_table_bucket(tableBucketARN=tb_arn), "NotFoundException"))
    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=tb_arn, namespace=[namespace])
    ctx.on_cleanup(
        _teardown(
            lambda: s3t.delete_namespace(tableBucketARN=tb_arn, namespace=namespace),
            "NotFoundException",
        )
    )

    partition = tb_arn.split(":")[1]
    glue_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    role_name = ctx.unique_name("sim2real-behav-migrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "migration.s3tables.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account, "aws:SourceArn": tb_arn}
                },
            }
        ],
    }
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:GetTable", "glue:GetPartitions", "glue:GetColumnStatisticsForPartition"],
                "Resource": [
                    f"{glue_arn}:catalog",
                    f"{glue_arn}:database/{database}",
                    f"{glue_arn}:table/{database}/{source_table}",
                ],
            },
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": f"arn:{partition}:s3:::{bucket}/rows/*",
            },
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:{partition}:s3:::{bucket}/reports/*"},
            {"Effect": "Allow", "Action": "s3tables:CreateTable", "Resource": tb_arn},
            {
                "Effect": "Allow",
                "Action": [
                    "s3tables:GetTable",
                    "s3tables:GetTableMetadataLocation",
                    "s3tables:UpdateTableMetadataLocation",
                    "s3tables:GetTableData",
                    "s3tables:PutTableData",
                    "s3tables:PutTableMaintenanceConfiguration",
                ],
                "Resource": f"{tb_arn}/table/*",
            },
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="migration-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="migration-access"),
            "NoSuchEntity",
        )
    )
    # fixed-wait: IAM propagation; the service assumes the new role asynchronously, so there is
    # no synchronous AccessDenied to retry on.
    time.sleep(12)

    dest_table = ctx.unique_name("sim2real_tbl_")
    source = {"glueTable": {"catalogId": ctx.account, "databaseName": database, "tableName": source_table}}
    output_bucket = f"arn:{partition}:s3:::{bucket}"
    prefixes = {
        "tableCompatibilityReport": "reports/",
        "objectCompatibilityReport": "reports/",
        "objectMigrationReport": "reports/",
    }
    ctx.on_cleanup(
        _teardown(
            lambda: s3t.delete_table(tableBucketARN=tb_arn, namespace=namespace, name=dest_table),
            "NotFoundException",
        )
    )
    started = s3t.start_table_migration(
        roleARN=role_arn,
        destinationTable={"tableBucketARN": tb_arn, "namespace": namespace, "name": dest_table},
        sourceType="glueTable",
        source=source,
        reviewMigrationPlan=True,
        migrationOutput={"bucket": output_bucket, "prefixes": prefixes},
    )
    migration_id = started["migrationId"]
    ctx.on_cleanup(lambda: _cancel_until_ended(ctx, s3t, migration_id))
    assert _MIGRATION_ID.match(migration_id), f"migrationId {migration_id!r} is not [a-z0-9-]+"
    assert started["state"] in {"new", "planning", "pendingReview"}, (
        f"StartTableMigration answered state {started['state']!r}"
    )

    held = _poll_state(s3t, migration_id, "pendingReview", _budget(ctx, 600.0))
    assert held["migrationId"] == migration_id, f"GetTableMigration named {held['migrationId']!r}"
    assert (held["tableBucketARN"], held["namespace"], held["name"]) == (tb_arn, namespace, dest_table), (
        f"destination echoed as {(held['tableBucketARN'], held['namespace'], held['name'])!r}"
    )
    assert (held["type"], held["sourceType"], held["source"]) == ("start", "glueTable", source), (
        f"type/sourceType/source were {(held['type'], held['sourceType'], held['source'])!r}"
    )
    assert held["roleARN"] == role_arn, "roleARN is not the role the migration was started with"
    assert held["reviewMigrationPlan"] is True, f"reviewMigrationPlan was {held['reviewMigrationPlan']!r}"
    assert held["hasValidPlan"] is True, f"hasValidPlan in pendingReview was {held.get('hasValidPlan')!r}"
    assert held["planningStats"]["objectsPlanned"] == 1, f"planningStats were {held['planningStats']!r}"
    assert held["migrationOutput"]["bucket"] == output_bucket, (
        f"migrationOutput.bucket was {held['migrationOutput']['bucket']!r}"
    )
    defaults = {
        "maintenanceSettings": {
            "icebergCompaction": {"targetFileSizeMB": 512, "strategy": "binpack"},
            "icebergSnapshotManagement": {"minSnapshotsToKeep": 3, "maxSnapshotAgeHours": 120},
        },
        "migrationPolicies": {"unmatchedSourceFieldsPolicy": "fail", "incompatibleValuesPolicy": "fail"},
    }
    assert held["dataMigration"] == defaults, f"dataMigration defaults were {held['dataMigration']!r}"
    report_key = held["migrationOutput"]["tableCompatibilityReport"].get("key", "")
    assert report_key.startswith(f"reports/{migration_id}/"), (
        f"table compatibility report key {report_key!r} is not under the prefix and migration id"
    )
    report = s3.head_object(Bucket=bucket, Key=report_key)
    assert report["ContentLength"] > 0, "the table compatibility report in the bucket is empty"
    table_arn = held.get("tableARN", "")
    assert re.match(rf"^{re.escape(tb_arn)}/table/[a-zA-Z0-9-_]+$", table_arn), (
        f"tableARN in pendingReview did not name a table in the destination bucket: {table_arn!r}"
    )

    created = s3t.get_table(tableBucketARN=tb_arn, namespace=namespace, name=dest_table)
    assert created["tableARN"] == table_arn, "GetTable's tableARN differs from the migration's tableARN"
    by_table = s3t.get_table_migration(tableARN=table_arn)
    assert by_table["migrationId"] == migration_id, (
        f"GetTableMigration by tableARN returned a different migration ({by_table['migrationId'] == migration_id})"
    )

    listed = _list_migrations(s3t, tableBucketARN=tb_arn, namespace=namespace, name=dest_table)
    rows = [m for m in listed if m["migrationId"] == migration_id]
    assert len(rows) == 1, f"ListTableMigrations under the table held {len(rows)} rows for the migration"
    assert (rows[0]["state"], rows[0]["type"], rows[0].get("tableARN")) == ("pendingReview", "start", table_arn), (
        f"listed row was {(rows[0]['state'], rows[0]['type'], rows[0].get('tableARN') == table_arn)!r}"
    )

    cancel = s3t.update_table_migration(migrationId=migration_id, requestedState="cancelled")
    assert cancel["migrationId"] == migration_id, "UpdateTableMigration answered for another migration"
    assert cancel["state"] in {"cancelling", "cancelled"}, f"cancel answered state {cancel['state']!r}"
    ended = _poll_state(s3t, migration_id, "cancelled", _budget(ctx, 300.0))
    assert ended["migrationStats"]["objectsMigrated"] == 0, (
        f"a migration cancelled in review migrated objects: {ended['migrationStats']!r}"
    )
    cancelled = _list_migrations(s3t, tableARN=table_arn, state="cancelled")
    assert [m["migrationId"] for m in cancelled] == [migration_id], (
        f"ListTableMigrations(state=cancelled) under the table held {len(cancelled)} rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
