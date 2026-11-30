"""athena-table-metadata-flattens-the-glue-storage-descriptor-into-parameters."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-table-metadata-flattens-the-glue-storage-descriptor-into-parameters"
GROUP = "catalog-projection"
SERVICES = ["athena", "glue", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Athena's GetTableMetadata on a table created through Glue returns the same 33 columns, and
    projects the Glue StorageDescriptor into flat Parameters keys: `location`, `inputformat`,
    `outputformat`, `serde.serialization.lib`, `serde.param.field.delim`.
    """
    athena = ctx.client("athena")
    bucket = _bucket(ctx)
    db = _database(ctx, _sql_name(ctx, "sim2real_cflog_md_"))
    location = f"s3://{bucket}/"
    table = _table(ctx, db, _table_input("cloudfront_access_logs", location))

    md = athena.get_table_metadata(CatalogName="AwsDataCatalog", DatabaseName=db,
                                   TableName=table)["TableMetadata"]
    assert (md["Name"], md["TableType"]) == (table, "EXTERNAL_TABLE"), (
        f"Athena reports {(md['Name'], md['TableType'])!r}"
    )
    cols = [(c["Name"], c["Type"]) for c in md["Columns"]]
    assert cols == list(_COLUMNS), f"Athena projects columns {cols!r}"
    assert md.get("PartitionKeys", []) == [], f"Athena reports partition keys {md.get('PartitionKeys')!r}"
    projected = {k: md["Parameters"].get(k) for k in (
        "location", "inputformat", "outputformat", "serde.serialization.lib",
        "serde.param.field.delim", "skip.header.line.count", "EXTERNAL")}
    assert projected == {
        "location": location, "inputformat": _INPUT_FORMAT, "outputformat": _OUTPUT_FORMAT,
        "serde.serialization.lib": _SERDE, "serde.param.field.delim": "\t",
        "skip.header.line.count": "2", "EXTERNAL": "TRUE",
    }, f"Athena's flattened parameters are {projected!r}"

    listed = []
    for page in athena.get_paginator("list_table_metadata").paginate(
            CatalogName="AwsDataCatalog", DatabaseName=db):
        listed += [t["Name"] for t in page["TableMetadataList"]]
    assert listed == [table], f"ListTableMetadata on the database returns {listed!r}"


#: The 33-column CloudFront standard-log schema, in its documented
#: order and with its types. Used as INPUT to the catalog; never as the expected value of a read.
_COLUMNS = (
    ("date", "date"), ("time", "string"), ("x_edge_location", "string"), ("sc_bytes", "bigint"),
    ("c_ip", "string"), ("cs_method", "string"), ("cs_host", "string"), ("cs_uri_stem", "string"),
    ("sc_status", "int"), ("cs_referer", "string"), ("cs_user_agent", "string"),
    ("cs_uri_query", "string"), ("cs_cookie", "string"), ("x_edge_result_type", "string"),
    ("x_edge_request_id", "string"), ("x_host_header", "string"), ("cs_protocol", "string"),
    ("cs_bytes", "bigint"), ("time_taken", "double"), ("x_forwarded_for", "string"),
    ("ssl_protocol", "string"), ("ssl_cipher", "string"),
    ("x_edge_response_result_type", "string"), ("cs_protocol_version", "string"),
    ("fle_status", "string"), ("fle_encrypted_fields", "string"), ("c_port", "int"),
    ("time_to_first_byte", "double"), ("x_edge_detailed_result_type", "string"),
    ("sc_content_type", "string"), ("sc_content_len", "bigint"), ("sc_range_start", "bigint"),
    ("sc_range_end", "bigint"),
)

#: The two header lines every CloudFront standard log file starts with.
_HEADER = (
    "#Version: 1.0\n"
    "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status "
    "cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id "
    "x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher "
    "x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port "
    "time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len "
    "sc-range-start sc-range-end\n"
)

_SERDE = "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"
_INPUT_FORMAT = "org.apache.hadoop.mapred.TextInputFormat"
_OUTPUT_FORMAT = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"


def _table_input(name: str, location: str, *, columns=_COLUMNS) -> dict:
    """The CloudFront-log TableInput, with the name and location supplied."""
    return {
        "Name": name,
        "Description": "CloudFront access logs",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"skip.header.line.count": "2", "EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": n, "Type": t} for n, t in columns],
            "Location": location,
            "InputFormat": _INPUT_FORMAT,
            "OutputFormat": _OUTPUT_FORMAT,
            "SerdeInfo": {"SerializationLibrary": _SERDE, "Parameters": {"field.delim": "\t"}},
        },
    }


def _sql_name(ctx, prefix: str) -> str:
    """A Glue/Athena identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _bucket(ctx, prefix: str = "sim2real-cflog-", **kwargs) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix).lower()
    # us-east-1 is named for S3's region-pinned legacy default: it alone REJECTS an explicit
    # LocationConstraint, so the region is read from ctx and only that one value is special-cased.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every version and delete marker, then the bucket; a failed delete raises."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _database(ctx, name: str, **extra) -> str:
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name, **extra}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_database(ctx, name))
    return name


def _drop_database(ctx, name: str) -> None:
    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _table(ctx, database: str, table_input: dict) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=database, TableInput=table_input)
    name = table_input["Name"].lower()
    ctx.on_cleanup(lambda: _drop_table(ctx, database, name))
    return name


def _drop_table(ctx, database: str, name: str) -> None:
    try:
        ctx.client("glue").delete_table(DatabaseName=database, Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


_QUERY_DEADLINE_S = 180


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
