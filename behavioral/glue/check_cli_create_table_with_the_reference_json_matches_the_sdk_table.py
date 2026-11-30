"""cli-create-table-with-the-reference-json-matches-the-sdk-table."""

from __future__ import annotations

import json
import subprocess
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-create-table-with-the-reference-json-matches-the-sdk-table"
GROUP = "cli-vs-sdk"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`aws glue create-table --table-input <json>` and the SDK's CreateTable with the same input
    produce catalog entries that agree field for field, including the tab field delimiter.
    """
    require_tools("aws")
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    db = _database(ctx, _sql_name(ctx, "sim2real_cflog_cli_"))
    location = f"s3://{bucket}/"

    sdk = _table(ctx, db, _table_input("via_sdk", location))
    ctx.on_cleanup(lambda: _drop_table(ctx, db, "via_cli"))
    # The CLI parses the JSON from argv and re-serialises it, so it can diverge from the SDK.
    r = subprocess.run(
        ["aws", "glue", "create-table", "--region", ctx.region, "--database-name", db,
         "--table-input", json.dumps(_table_input("via_cli", location))],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, f"aws glue create-table failed rc={r.returncode}: {r.stderr[-400:]!r}"

    g = subprocess.run(
        ["aws", "glue", "get-table", "--region", ctx.region, "--database-name", db,
         "--name", "via_cli", "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert g.returncode == 0, f"aws glue get-table failed rc={g.returncode}: {g.stderr[-400:]!r}"
    via_cli_cli = json.loads(g.stdout)["Table"]

    via_sdk = glue.get_table(DatabaseName=db, Name=sdk)["Table"]
    via_cli = glue.get_table(DatabaseName=db, Name="via_cli")["Table"]
    for label, table in (("cli-created", via_cli), ("sdk-created", via_sdk)):
        assert len(table["StorageDescriptor"]["Columns"]) == 33, (
            f"the {label} table holds {len(table['StorageDescriptor']['Columns'])} columns"
        )
    assert via_cli["StorageDescriptor"] == via_sdk["StorageDescriptor"], (
        f"the two front ends stored different StorageDescriptors:\n cli={via_cli['StorageDescriptor']!r}"
        f"\n sdk={via_sdk['StorageDescriptor']!r}"
    )
    assert (via_cli["Parameters"], via_cli["TableType"], via_cli.get("Description")) == (
        via_sdk["Parameters"], via_sdk["TableType"], via_sdk.get("Description")), (
        f"table-level fields differ: cli={(via_cli['Parameters'], via_cli['TableType'])!r} "
        f"sdk={(via_sdk['Parameters'], via_sdk['TableType'])!r}"
    )
    assert via_cli_cli["StorageDescriptor"]["SerdeInfo"]["Parameters"] == {"field.delim": "\t"}, (
        f"the CLI reads the delimiter back as "
        f"{via_cli_cli['StorageDescriptor']['SerdeInfo']['Parameters']!r}"
    )


#: The 33-column CloudFront standard-log schema, in its order and with its types. Used as INPUT
#: to the catalog; never as the expected value of a read.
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
    # us-east-1 is S3's default region and alone rejects an explicit LocationConstraint, so the
    # region is read from ctx and only that one value is special-cased.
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
