"""athena-table-metadata-projects-storage-descriptor-into-parameters."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "athena-table-metadata-projects-storage-descriptor-into-parameters"
GROUP = "table-not-view"
SERVICES = ['athena', 'cloudformation', 'glue']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Athena's GetTableMetadata for a table declared with no TableType reports none of its own,
    and projects the Glue storage descriptor into exactly four lower-case Parameters (inputformat,
    location, outputformat, serde.serialization.lib), with the declared columns in order."""
    bucket = _make_bucket(ctx)
    db = _make_database(ctx)
    table = _make_table(ctx, db, bucket)
    meta = ctx.client("athena").get_table_metadata(
        CatalogName="AwsDataCatalog", DatabaseName=db, TableName=table)["TableMetadata"]
    assert "TableType" not in meta, f"Athena invents TableType {meta.get('TableType')!r} for a table that declares none"
    assert meta.get("Parameters") == {
        "inputformat": "org.apache.hadoop.mapred.TextInputFormat",
        "location": f"s3://{bucket}/data/",
        "outputformat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
        "serde.serialization.lib": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
    }, f"Athena projected Parameters {meta.get('Parameters')!r}"
    cols = [(c["Name"], c["Type"]) for c in meta.get("Columns", [])]
    assert cols == [(c["Name"], c["Type"]) for c in _COLUMNS], f"Athena reports columns {cols!r}"


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object VERSION and delete marker; return what remains.

    The data bucket is versioned, exactly as the table declares it, so a plain delete_objects
    leaves versions behind and the bucket delete fails BucketNotEmpty. NoSuchBucket means nothing
    is left; any other failure raises, so a failed teardown is never recorded as clean.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _make_bucket(ctx) -> str:
    """A private bucket for table data and query results, deleted (every version) on cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-athorigin-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _drop() -> None:
        _empty_bucket(ctx, bucket)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_drop)
    return bucket


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table and view inside it."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-athorigin-db-")
    glue.create_database(DatabaseInput={"Name": db})

    def _drop() -> None:
        from botocore.exceptions import ClientError

        try:
            glue.delete_database(Name=db)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return db


#: A table with NO TableType and a bare LazySimpleSerDe (no field.delim). Both omissions are
#: load-bearing for what Athena reports.
_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


def _make_table(ctx, db: str, bucket: str, *, table_type: str | None = None) -> str:
    """A table created directly through the Glue API, with no TableType unless given one."""
    name = ctx.unique_name("sim2real-athorigin-tbl-")
    table_input = {
        "Name": name,
        "StorageDescriptor": {
            "Columns": [dict(c) for c in _COLUMNS],
            "Location": f"s3://{bucket}/data/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
            },
        },
    }
    if table_type is not None:
        table_input["TableType"] = table_type
    ctx.client("glue").create_table(DatabaseName=db, TableInput=table_input)
    return name  # the database's cascade delete owns its cleanup


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
