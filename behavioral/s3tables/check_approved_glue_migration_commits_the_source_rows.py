"""approved-glue-migration-commits-the-source-rows."""
from __future__ import annotations

import io
import json
import re
import time
import zlib
from urllib.parse import urlparse

import pyarrow as pa
import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approved-glue-migration-commits-the-source-rows"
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


class _AvroReader:
    """Decodes Avro binary data by its writer schema, enough to walk Iceberg manifest files."""

    def __init__(self, data: bytes) -> None:
        self.buf = io.BytesIO(data)
        self.named: dict = {}

    def raw(self, n: int) -> bytes:
        got = self.buf.read(n)
        if len(got) != n:
            raise AssertionError(f"Avro data ended early: wanted {n} bytes, got {len(got)}")
        return got

    def long(self) -> int:
        shift, acc = 0, 0
        while True:
            byte = self.raw(1)[0]
            acc |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return (acc >> 1) ^ -(acc & 1)

    def blocks(self, item):
        while True:
            count = self.long()
            if count == 0:
                return
            if count < 0:
                count = -count
                self.long()
            for _ in range(count):
                yield item()

    def value(self, schema):
        if isinstance(schema, list):
            return self.value(schema[self.long()])
        if isinstance(schema, str):
            schema = self.named.get(schema, {"type": schema})
        kind = schema["type"]
        if isinstance(kind, (list, dict)) or kind in self.named:
            return self.value(kind)
        if kind == "null":
            return None
        if kind == "boolean":
            return self.raw(1) != b"\x00"
        if kind in ("int", "long"):
            return self.long()
        if kind == "float":
            return self.raw(4)
        if kind == "double":
            return self.raw(8)
        if kind == "bytes":
            return self.raw(self.long())
        if kind == "string":
            return self.raw(self.long()).decode("utf-8")
        if kind == "fixed":
            self.named.setdefault(schema["name"], schema)
            return self.raw(schema["size"])
        if kind == "enum":
            self.named.setdefault(schema["name"], schema)
            return schema["symbols"][self.long()]
        if kind == "array":
            return list(self.blocks(lambda: self.value(schema["items"])))
        if kind == "map":
            return dict(self.blocks(lambda: (self.value("string"), self.value(schema["values"]))))
        if kind == "record":
            self.named.setdefault(schema["name"], schema)
            return {f["name"]: self.value(f["type"]) for f in schema["fields"]}
        raise AssertionError(f"Avro type {kind!r} is not one an Iceberg manifest uses")


def _avro_records(data: bytes) -> list:
    """Every record in an Avro object container file (null or deflate codec)."""
    head = _AvroReader(data)
    if head.raw(4) != b"Obj\x01":
        raise AssertionError("manifest object does not start with the Avro container magic")
    meta = dict(head.blocks(lambda: (head.value("string"), head.value("bytes"))))
    schema = json.loads(meta["avro.schema"])
    codec = meta.get("avro.codec", b"null").decode()
    sync = head.raw(16)
    records = []
    while head.buf.tell() < len(data):
        count = head.long()
        block = head.raw(head.long())
        if codec == "deflate":
            block = zlib.decompress(block, -15)
        elif codec != "null":
            raise AssertionError(f"manifest Avro codec {codec!r} is neither null nor deflate")
        body = _AvroReader(block)
        records.extend(body.value(schema) for _ in range(count))
        if head.raw(16) != sync:
            raise AssertionError("Avro block did not end with the file's sync marker")
    return records


def _s3_bytes(s3, url: str) -> bytes:
    parsed = urlparse(url)
    return s3.get_object(Bucket=parsed.netloc, Key=parsed.path.lstrip("/"))["Body"].read()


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


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Approving a reviewed migration by its table ARN copies the Glue table's Parquet rows into
    the destination Iceberg table: it ends succeeded with its report, and the table's current
    snapshot holds one data file, under the table's own location, with exactly those rows.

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
    assert held["hasValidPlan"] is True, f"hasValidPlan in pendingReview was {held.get('hasValidPlan')!r}"
    table_arn = held.get("tableARN", "")
    assert re.match(rf"^{re.escape(tb_arn)}/table/[a-zA-Z0-9-_]+$", table_arn), (
        f"tableARN in pendingReview did not name a table in the destination bucket: {table_arn!r}"
    )

    approve = s3t.update_table_migration(tableARN=table_arn, requestedState="queued")
    assert approve["migrationId"] == migration_id, "approving by tableARN answered for another migration"
    assert approve["state"] in {"queued", "migrating", "succeeded"}, f"approval answered {approve['state']!r}"
    done = _poll_state(s3t, migration_id, "succeeded", _budget(ctx, 900.0))
    stats = (done["migrationStats"]["objectsMigrated"], done["migrationStats"]["objectsFailedMigration"],
             done["migrationStats"]["objectsPendingMigration"])
    assert stats == (1, 0, 0), f"(migrated, failed, pending) after success were {stats!r}"
    migration_report = done["migrationOutput"]["objectMigrationReport"].get("key", "")
    assert migration_report.startswith(f"reports/{migration_id}/"), (
        f"object migration report key {migration_report!r} is not under the prefix and migration id"
    )
    assert s3.head_object(Bucket=bucket, Key=migration_report)["ContentLength"] > 0, (
        "the object migration report in the bucket is empty"
    )

    listed = _list_migrations(s3t, tableBucketARN=tb_arn, state="succeeded")
    assert [m["migrationId"] for m in listed if m.get("tableARN") == table_arn] == [migration_id], (
        "ListTableMigrations(state=succeeded) in the bucket did not list the migration once"
    )

    location = s3t.get_table_metadata_location(tableBucketARN=tb_arn, namespace=namespace, name=dest_table)
    parsed = urlparse(location["metadataLocation"])
    assert parsed.scheme == "s3" and parsed.path.endswith(".metadata.json"), (
        f"metadataLocation {location['metadataLocation']!r} is not an s3 metadata.json URL"
    )
    metadata = json.loads(_s3_bytes(s3, location["metadataLocation"]))
    schema = next(s for s in metadata["schemas"] if s["schema-id"] == metadata["current-schema-id"])
    columns = [(f["name"], f["type"]) for f in schema["fields"]]
    assert columns == [("id", "int"), ("label", "string")], f"destination schema columns were {columns!r}"
    current = next(s for s in metadata["snapshots"] if s["snapshot-id"] == metadata["current-snapshot-id"])
    assert current["summary"].get("total-records") == "3", (
        f"the current snapshot holds {current['summary'].get('total-records')!r} records, expected '3'"
    )

    # The rows themselves: follow the current snapshot's manifest list to its live data files.
    data_files = []
    for manifest in _avro_records(_s3_bytes(s3, current["manifest-list"])):
        for entry in _avro_records(_s3_bytes(s3, manifest["manifest_path"])):
            if entry["status"] != 2 and entry["data_file"]["content"] == 0:
                data_files.append(entry["data_file"]["file_path"])
    assert len(data_files) == 1, f"the current snapshot lists {len(data_files)} live data files, expected 1"
    table_root = metadata["location"].rstrip("/") + "/"
    assert data_files[0].startswith(table_root), (
        "the migrated data file does not live under the destination table's own location"
    )
    rows = pq.read_table(io.BytesIO(_s3_bytes(s3, data_files[0])), columns=["id", "label"])
    got = sorted(zip(rows.column("id").to_pylist(), rows.column("label").to_pylist()))
    assert got == [(1, "red"), (2, "green"), (3, "blue")], f"the destination table's rows were {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
