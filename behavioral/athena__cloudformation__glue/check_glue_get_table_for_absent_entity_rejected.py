"""glue-get-table-for-absent-entity-rejected."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "glue-get-table-for-absent-entity-rejected"
GROUP = "table-lookup"
SERVICES = ['athena', 'cloudformation', 'glue']

#: Athena relays the Glue error with Glue's own per-call request id, which no caller can know.
_REQUEST_ID = re.compile(r"Request ID: [0-9a-f-]+;")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Glue GetTable is EntityNotFoundException for an absent table in an existing database and for
    any table in an absent database; Athena GetTableMetadata on that same absent table is
    MetadataException instead. A real table resolves identically through both."""
    bucket = _make_bucket(ctx)
    db = _make_database(ctx)
    table = _make_table(ctx, db, bucket)
    glue = ctx.client("glue")
    ath = ctx.client("athena")

    got = glue.get_table(DatabaseName=db, Name=table)["Table"]["Name"]
    assert got == table, f"the real table resolves as {got!r}"
    meta = ath.get_table_metadata(CatalogName="AwsDataCatalog", DatabaseName=db, TableName=table)["TableMetadata"]
    assert meta["Name"] == table, f"Athena resolved {meta['Name']!r}"

    code, message = _error(lambda: glue.get_table(DatabaseName=db, Name="sim2real_absent_tbl"))
    assert (code, message) == ("EntityNotFoundException", "Entity Not Found"), (
        f"GetTable(absent table) returned ({code!r}, {message!r})"
    )
    absent_db = ctx.unique_name("sim2real-athorigin-nodb-")
    code, message = _error(lambda: glue.get_table(DatabaseName=absent_db, Name=table))
    assert (code, message) == ("EntityNotFoundException", "Entity Not Found"), (
        f"GetTable(absent database) returned ({code!r}, {message!r})"
    )
    code, message = _error(lambda: ath.get_table_metadata(
        CatalogName="AwsDataCatalog", DatabaseName=db, TableName="sim2real_absent_tbl"))
    message = _REQUEST_ID.sub("Request ID: <id>;", message)
    expected_message = (
        "Entity Not Found (Service: AmazonDataCatalog; Status Code: 400; "
        "Error Code: EntityNotFoundException; Request ID: <id>; Proxy: null)"
    )
    assert (code, message) == ("MetadataException", expected_message), (
        f"GetTableMetadata(absent table) returned ({code!r}, {message!r})"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object VERSION and delete marker; return what remains.

    The data bucket is versioned, so a plain delete_objects leaves
    versions behind and the bucket delete fails BucketNotEmpty. NoSuchBucket means nothing is left.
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
        try:
            glue.delete_database(Name=db)
        except Exception as exc:  # noqa: BLE001
            if "EntityNotFound" not in str(exc):
                raise

    ctx.on_cleanup(_drop)
    return db


#: The table, column for column: a CDK `CfnTable` with NO tableType and a bare
#: LazySimpleSerDe (no field.delim). Both omissions are load-bearing for what Athena reports.
_COLUMNS = [
    {"Name": "id", "Type": "bigint"},
    {"Name": "name", "Type": "string"},
    {"Name": "timestamp", "Type": "timestamp"},
]


def _make_table(ctx, db: str, bucket: str, *, table_type: str | None = None) -> str:
    """The table shape, created through the Glue API exactly as the CFN handler does."""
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
