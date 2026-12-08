"""sync-table-migration-carries-new-source-objects-into-the-table."""
from __future__ import annotations

import io
import json
import time
from urllib.parse import urlparse

import pyarrow as pa
import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sync-table-migration-carries-new-source-objects-into-the-table"
GROUP = "table-migration"
SERVICES = ["glue", "s3", "s3tables"]

_TERMINAL = {"succeeded", "failed", "cancelled"}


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


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(60.0, min(cap_s, left - 90.0))


def _parquet(first_id: int, labels: list[str]) -> bytes:
    ids = list(range(first_id, first_id + len(labels)))
    buf = io.BytesIO()
    pq.write_table(pa.table({"item_id": pa.array(ids, pa.int64()),
                             "label": pa.array(labels, pa.string())}), buf)
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                  for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _wait_terminal(s3t, migration_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = s3t.get_table_migration(migrationId=migration_id)
        if got["state"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"migration still {got['state']!r} after {budget_s:.0f}s of polling")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _settle(s3t, migration_id: str, budget_s: float) -> None:
    """Cleanup step: wait until the migration stops using its role and buckets."""
    try:
        _wait_terminal(s3t, migration_id, budget_s)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _total_records(s3t, s3, bucket_arn: str, namespace: str, table: str) -> str | None:
    loc = s3t.get_table_metadata_location(
        tableBucketARN=bucket_arn, namespace=namespace, name=table).get("metadataLocation")
    if not loc:
        return None
    parsed = urlparse(loc)
    meta = json.loads(s3.get_object(Bucket=parsed.netloc,
                                    Key=parsed.path.lstrip("/"))["Body"].read())
    for snap in meta.get("snapshots") or []:
        if snap.get("snapshot-id") == meta.get("current-snapshot-id"):
            return snap.get("summary", {}).get("total-records")
    return None


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Glue Parquet table migrated into a table bucket, then synced after a new source object
    lands, reaches succeeded twice and the destination holds the rows of both objects.
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    account = ctx.account

    source_bucket = ctx.unique_name("sim2real-xsvc-migsrc-")
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=source_bucket, **loc)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, source_bucket), "NoSuchBucket"))
    s3.put_object(Bucket=source_bucket, Key="data/part-00000.parquet",
                  Body=_parquet(1, ["anchor", "bolt", "clamp"]))

    database = ctx.unique_name("sim2real-xsvc-migdb-").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    source_table = "parts"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": source_table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"EXTERNAL": "TRUE", "classification": "parquet"},
        "StorageDescriptor": {
            "Columns": [{"Name": "item_id", "Type": "bigint"}, {"Name": "label", "Type": "string"}],
            "Location": f"s3://{source_bucket}/data/",
            "InputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary":
                    "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=source_table),
        "EntityNotFoundException"))

    table_bucket = ctx.unique_name("sim2real-xsvc-migdst-")
    bucket_arn = s3t.create_table_bucket(name=table_bucket)["arn"]
    ctx.on_cleanup(_teardown(lambda: s3t.delete_table_bucket(tableBucketARN=bucket_arn),
                             "NotFoundException"))
    namespace = "inventory"
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[namespace])
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=namespace),
        "NotFoundException"))

    partition = bucket_arn.split(":")[1]
    glue_prefix = f"arn:{partition}:glue:{ctx.region}:{account}"
    role_name = ctx.unique_name("sim2real-xsvc-migrole-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"Service": "migration.s3tables.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": account}}}],
    }), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="migrate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["glue:GetTable", "glue:GetPartitions",
                        "glue:GetColumnStatisticsForPartition"],
             "Resource": [f"{glue_prefix}:catalog", f"{glue_prefix}:database/{database}",
                          f"{glue_prefix}:table/{database}/{source_table}"]},
            {"Effect": "Allow", "Action": "s3:ListBucket",
             "Resource": f"arn:{partition}:s3:::{source_bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{partition}:s3:::{source_bucket}/data/*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{source_bucket}/reports/*"},
            {"Effect": "Allow", "Action": "s3tables:CreateTable", "Resource": bucket_arn},
            {"Effect": "Allow",
             "Action": ["s3tables:GetTable", "s3tables:GetTableMetadataLocation",
                        "s3tables:UpdateTableMetadataLocation", "s3tables:GetTableData",
                        "s3tables:PutTableData", "s3tables:PutTableMaintenanceConfiguration"],
             "Resource": f"{bucket_arn}/table/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="migrate"),
        "NoSuchEntity"))
    iam.get_waiter("role_exists").wait(RoleName=role_name,
                                       WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    # fixed-wait: IAM propagation; no API reports when a new trust policy becomes effective
    time.sleep(10)

    output = {"bucket": f"arn:{partition}:s3:::{source_bucket}",
              "prefixes": {"tableCompatibilityReport": "reports/table/",
                           "objectCompatibilityReport": "reports/objects/",
                           "objectMigrationReport": "reports/migrated/"}}
    destination = "parts"
    started = s3t.start_table_migration(
        roleARN=role_arn, sourceType="glueTable",
        source={"glueTable": {"catalogId": account, "databaseName": database,
                              "tableName": source_table}},
        destinationTable={"tableBucketARN": bucket_arn, "namespace": namespace,
                          "name": destination},
        migrationOutput=output,
    )
    start_id = started["migrationId"]
    ctx.on_cleanup(_teardown(
        lambda: s3t.delete_table(tableBucketARN=bucket_arn, namespace=namespace,
                                 name=destination), "NotFoundException"))
    ctx.on_cleanup(lambda: _settle(s3t, start_id, _budget(ctx, 600.0)))

    first = _wait_terminal(s3t, start_id, _budget(ctx, 600.0))
    assert first["state"] == "succeeded", (
        f"the start migration ended {first['state']!r}: {first.get('failureReason')!r}")
    assert first["type"] == "start" and first["hasValidPlan"] is True, (
        f"the start migration reads type {first['type']!r}, hasValidPlan "
        f"{first.get('hasValidPlan')!r}")
    assert first["migrationStats"].get("objectsMigrated") == 1, (
        f"the start migration moved {first['migrationStats']!r}; one source object existed")
    table_arn = first["tableARN"]

    s3.put_object(Bucket=source_bucket, Key="data/part-00001.parquet",
                  Body=_parquet(4, ["dowel", "eyelet"]))
    synced = s3t.sync_table_migration(roleARN=role_arn, tableARN=table_arn,
                                      migrationOutput=output)
    sync_id = synced["migrationId"]
    ctx.on_cleanup(lambda: _settle(s3t, sync_id, _budget(ctx, 600.0)))
    assert sync_id != start_id, "the sync reused the start migration's id"

    second = _wait_terminal(s3t, sync_id, _budget(ctx, 600.0))
    assert second["state"] == "succeeded", (
        f"the sync ended {second['state']!r}: {second.get('failureReason')!r}")
    assert second["type"] == "sync" and second["tableARN"] == table_arn, (
        f"the sync reads type {second['type']!r} on a "
        f"{'matching' if second.get('tableARN') == table_arn else 'different'} table")
    assert second["migrationStats"].get("objectsFailedMigration") == 0, (
        f"the sync reports failed objects: {second['migrationStats']!r}")

    deadline = time.monotonic() + _budget(ctx, 120.0)
    while (total := _total_records(s3t, s3, bucket_arn, namespace, destination)) != "5":
        if time.monotonic() > deadline:
            raise AssertionError(f"the destination's current snapshot holds {total!r} records, "
                                 f"expected the 5 rows of both source objects")
        time.sleep(2)

    listed = set()
    for page in s3t.get_paginator("list_table_migrations").paginate(tableARN=table_arn):
        listed.update((m["migrationId"], m["type"]) for m in page["migrations"])
    assert {(start_id, "start"), (sync_id, "sync")} <= listed, (
        f"ListTableMigrations for the table lists {len(listed)} migration(s) without both "
        f"the start and the sync")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
