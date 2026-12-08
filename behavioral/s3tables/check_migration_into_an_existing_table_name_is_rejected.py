"""migration-into-an-existing-table-name-is-rejected."""
from __future__ import annotations

import io
import json
import re
import time

import pyarrow as pa
import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "migration-into-an-existing-table-name-is-rejected"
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartTableMigration naming a destination table that already exists is refused with
    ConflictException and starts nothing; the same request naming a new table is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-migrate-setting-up.html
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

    source = {"glueTable": {"catalogId": ctx.account, "databaseName": database, "tableName": source_table}}
    report_prefixes = {
        "tableCompatibilityReport": "reports/",
        "objectCompatibilityReport": "reports/",
        "objectMigrationReport": "reports/",
    }
    output = {"bucket": f"arn:{partition}:s3:::{bucket}", "prefixes": report_prefixes}

    taken = ctx.unique_name("sim2real_tbl_")
    existing_arn = s3t.create_table(tableBucketARN=tb_arn, namespace=namespace, name=taken, format="ICEBERG")[
        "tableARN"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: s3t.delete_table(tableBucketARN=tb_arn, namespace=namespace, name=taken),
            "NotFoundException",
        )
    )

    def start(name):
        return s3t.start_table_migration(
            roleARN=role_arn,
            destinationTable={"tableBucketARN": tb_arn, "namespace": namespace, "name": name},
            sourceType="glueTable",
            source=source,
            reviewMigrationPlan=True,
            migrationOutput=output,
        )

    got = _refusal(lambda: start(taken))
    assert got == (
        "ConflictException",
        "A table already exists at the specified destination. If a migration created the table, use "
        "SyncTableMigration to add data to it. Otherwise, choose a different table name, or delete the "
        "existing table.",
    ), f"a migration into an existing table name answered {got!r}"
    under_taken = _list_migrations(s3t, tableBucketARN=tb_arn, namespace=namespace, name=taken)
    assert under_taken == [], f"the refused start left {len(under_taken)} migration(s) under the existing table"
    kept = s3t.get_table(tableBucketARN=tb_arn, namespace=namespace, name=taken)
    assert kept["tableARN"] == existing_arn, "the existing table was replaced by the refused start"

    # The legal neighbour: the same request naming a table that does not exist is accepted.
    fresh = ctx.unique_name("sim2real_tbl_")
    ctx.on_cleanup(
        _teardown(
            lambda: s3t.delete_table(tableBucketARN=tb_arn, namespace=namespace, name=fresh),
            "NotFoundException",
        )
    )
    accepted = start(fresh)
    ctx.on_cleanup(lambda: _cancel_until_ended(ctx, s3t, accepted["migrationId"]))
    assert _MIGRATION_ID.match(accepted["migrationId"]), f"migrationId {accepted['migrationId']!r} is malformed"
    assert accepted["state"] in {"new", "planning", "pendingReview"}, (
        f"the control start answered state {accepted['state']!r}"
    )
    _poll_state(s3t, accepted["migrationId"], "pendingReview", _budget(ctx, 600.0))
    under_fresh = _list_migrations(s3t, tableBucketARN=tb_arn, namespace=namespace, name=fresh)
    assert [m["migrationId"] for m in under_fresh] == [accepted["migrationId"]], (
        f"the accepted start is listed {len(under_fresh)} time(s) under its table"
    )
    s3t.update_table_migration(migrationId=accepted["migrationId"], requestedState="cancelled")
    _poll_state(s3t, accepted["migrationId"], "cancelled", _budget(ctx, 300.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
