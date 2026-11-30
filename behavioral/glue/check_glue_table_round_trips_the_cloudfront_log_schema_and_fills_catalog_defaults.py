"""glue-table-round-trips-the-cloudfront-log-schema-and-fills-catalog-defaults."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-table-round-trips-the-cloudfront-log-schema-and-fills-catalog-defaults"
GROUP = "catalog-round-trip"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A 33-column CloudFront log table round-trips in order through GetTable, gains catalog
    defaults (Retention, VersionId, Compressed, ...), and keeps omitted keys (PartitionKeys) absent.
    """
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    db = _database(ctx, _sql_name(ctx, "sim2real_cflog_rt_"),
                   Description="Database for CloudFront distribution logs")
    location = f"s3://{bucket}/"
    name = _table(ctx, db, _table_input("cloudfront_access_logs", location))

    database = glue.get_database(Name=db)["Database"]
    assert database["Name"] == db, f"get_database returned {database['Name']!r} for {db!r}"
    assert database.get("Description") == "Database for CloudFront distribution logs", (
        f"the database description did not round-trip: {database.get('Description')!r}"
    )
    assert "LocationUri" not in database, (
        f"the database was created with no LocationUri but reports {database.get('LocationUri')!r}"
    )

    table = glue.get_table(DatabaseName=db, Name=name)["Table"]
    sd = table["StorageDescriptor"]
    want_cols = [{"Name": n, "Type": t} for n, t in _COLUMNS]
    got_cols = [{"Name": c["Name"], "Type": c["Type"]} for c in sd["Columns"]]
    assert len(got_cols) == 33, f"expected 33 columns, GetTable returned {len(got_cols)}"
    diff = [(i, g, w) for i, (g, w) in enumerate(zip(got_cols, want_cols)) if g != w]
    assert diff == [], f"the column list did not round-trip in order; (index, got, sent): {diff!r}"
    assert sd["Location"] == location, (
        f"Location came back {sd['Location']!r}, the caller declared {location!r} (the trailing "
        f"slash included)"
    )
    assert (sd["InputFormat"], sd["OutputFormat"]) == (_INPUT_FORMAT, _OUTPUT_FORMAT), (
        f"formats came back {(sd['InputFormat'], sd['OutputFormat'])!r}"
    )
    assert sd["SerdeInfo"] == {"SerializationLibrary": _SERDE,
                               "Parameters": {"field.delim": "\t"}}, (
        f"SerdeInfo came back {sd['SerdeInfo']!r}; the tab delimiter must survive as '\\t'"
    )
    assert table["Parameters"] == {"skip.header.line.count": "2", "EXTERNAL": "TRUE"}, (
        f"table Parameters came back {table['Parameters']!r}; the catalog must neither drop nor "
        f"add a key on the API route"
    )
    assert (table["TableType"], table.get("Description"), table["DatabaseName"]) == (
        "EXTERNAL_TABLE", "CloudFront access logs", db), (
        f"declared fields came back {(table['TableType'], table.get('Description'), table['DatabaseName'])!r}"
    )

    # Defaults the catalog fills in.
    defaults = {
        "Retention": table.get("Retention"),
        "VersionId": table.get("VersionId"),
        "IsRegisteredWithLakeFormation": table.get("IsRegisteredWithLakeFormation"),
        "Compressed": sd.get("Compressed"),
        "NumberOfBuckets": sd.get("NumberOfBuckets"),
        "StoredAsSubDirectories": sd.get("StoredAsSubDirectories"),
        "SortColumns": sd.get("SortColumns"),
    }
    assert defaults == {
        "Retention": 0, "VersionId": "0", "IsRegisteredWithLakeFormation": False,
        "Compressed": False, "NumberOfBuckets": 0, "StoredAsSubDirectories": False,
        "SortColumns": [],
    }, f"the catalog defaults are {defaults!r}"
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert table.get("CreatedBy") == caller, (
        f"CreatedBy is {table.get('CreatedBy')!r}, the creating principal is {caller!r}"
    )

    # The API route never sent these; the DDL route does fill them.
    invented = sorted(k for k in ("PartitionKeys", "Owner", "LastAccessTime") if k in table)
    invented += sorted(f"StorageDescriptor.{k}" for k in ("BucketColumns", "Parameters",
                                                         "SkewedInfo") if k in sd)
    assert invented == [], f"the catalog invented keys the caller never sent: {invented!r}"


#: The 33-column CloudFront standard-log schema, in order with types; used as catalog input.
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


def _log_row(i: int, *, status: int = 200, size: int = 1000, rng: tuple | None = None) -> str:
    """One tab-separated CloudFront log line. `-` is CloudFront's spelling of an empty field."""
    host = "d111111abcdef8.cloudfront.net"
    fields = [
        f"2026-01-0{1 + i % 3}", f"12:00:{i % 60:02d}", "SEA19-C1", str(size + i),
        f"192.0.2.{i % 250 + 1}", "GET", host, f"/img/{i}.png", str(status), "-",
        "Mozilla/5.0%20(X11)", "-", "-", "Hit", f"req{i:04d}abc==", host, "https", str(100 + i),
        f"0.{i % 999 + 1:03d}", "-", "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Hit", "HTTP/2.0", "-",
        "-", str(40000 + i), "0.001", "Hit", "image/png", str(size + i),
        rng[0] if rng else "-", rng[1] if rng else "-",
    ]
    assert len(fields) == len(_COLUMNS), f"log row has {len(fields)} fields, schema has 33"
    return "\t".join(fields)


def _log_body(rows: list[str]) -> bytes:
    return (_HEADER + "\n".join(rows) + "\n").encode()


def _table_input(name: str, location: str, *, columns=_COLUMNS) -> dict:
    """A CloudFront-log TableInput with the given name and location."""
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _bucket(ctx, prefix: str = "sim2real-cflog-", **kwargs) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix).lower()
    # us-east-1 is S3's default region and alone rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Every version and delete marker, then the bucket. A failure raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("NoSuchBucket",):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    out: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents") or []]
    return sorted(out)


def _workgroup(ctx, bucket: str | None) -> str:
    """A private workgroup, so no check depends on how `primary` is configured in this account."""
    athena = ctx.client("athena")
    name = ctx.unique_name("sim2real-cflog-wg-")
    kwargs = {}
    if bucket is not None:
        kwargs["Configuration"] = {
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"}}
    athena.create_work_group(Name=name, **kwargs)
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    return name


def _database(ctx, name: str, **extra) -> str:
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name, **extra})
    ctx.on_cleanup(lambda: _drop_database(ctx, name))
    return name


def _drop_database(ctx, name: str) -> None:
    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise RuntimeError(f"could not delete database {name}: {exc}") from exc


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
            raise RuntimeError(f"could not delete table {database}.{name}: {exc}") from exc


_QUERY_DEADLINE_S = 180


def _query(ctx, workgroup: str, sql: str, **kwargs) -> tuple[str, dict]:
    """Start a query and poll it to a TERMINAL state. Returns (id, the QueryExecution)."""
    athena = ctx.client("athena")
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup, **kwargs)[
        "QueryExecutionId"]
    execution = _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=_QUERY_DEADLINE_S, interval_s=1.0, description=f"query {qid} terminal")
    return qid, execution


def _rows(ctx, qid: str) -> list[list]:
    """Every result row after the header row, paginated."""
    rows: list[list] = []
    for page in ctx.client("athena").get_paginator("get_query_results").paginate(
            QueryExecutionId=qid):
        rows += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:]


def _select(ctx, workgroup: str, sql: str) -> list[list]:
    """A query that must SUCCEED; its rows."""
    qid, execution = _query(ctx, workgroup, sql)
    status = execution["Status"]
    assert status["State"] == "SUCCEEDED", (
        f"{sql!r} ended {status['State']!r}: {status.get('StateChangeReason')!r}"
    )
    return _rows(ctx, qid)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
